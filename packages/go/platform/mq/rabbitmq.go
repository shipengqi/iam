package mq

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/retrypolicy"
	amqp "github.com/rabbitmq/amqp091-go"
)

// rabbitExchange is the durable topic exchange used by all work queues.
const rabbitExchange = "iam.events"

// rabbitDLX and rabbitDeadQueue make failed delivery observable instead of
// silently NACKing a message away.
const (
	rabbitDLX       = "iam.dlx"
	rabbitDeadQueue = "iam:dead"
)

// defaultPrefetch bounds unacknowledged deliveries per consumer channel.
// Without basic.qos the broker pushes the entire queue to every consumer at
// once, so a crash redelivers far more work than the handler can absorb.
const defaultPrefetch = 20

// RabbitChannel is the minimal *amqp.Channel surface used by the adapter.
type RabbitChannel interface {
	ExchangeDeclare(name, kind string, durable, autoDelete, internal, noWait bool, args amqp.Table) error
	PublishWithContext(ctx context.Context, exchange, key string, mandatory, immediate bool, msg amqp.Publishing) error
	QueueDeclare(name string, durable, autoDelete, exclusive, noWait bool, args amqp.Table) (amqp.Queue, error)
	QueueBind(name, key, exchange string, noWait bool, args amqp.Table) error
	Consume(queue, consumer string, autoAck, exclusive, noLocal, noWait bool, args amqp.Table) (<-chan amqp.Delivery, error)
	Qos(prefetchCount, prefetchSize int, global bool) error
	Ack(tag uint64, multiple bool) error
	Nack(tag uint64, multiple, requeue bool) error
	Close() error
}

// confirmChannel is the publisher-confirm surface of *amqp.Channel. It is
// optional so in-memory test channels without confirm support remain valid.
//
// The signatures must mirror amqp091-go exactly: the library declares
// `NotifyPublish(chan amqp.Confirmation)` and `NotifyReturn(chan amqp.Return)`
// with a single argument. A two-argument interface never matches *amqp.Channel,
// so the type assertion silently fails and confirms are disabled in production.
type confirmChannel interface {
	Confirm(noWait bool) error
	NotifyPublish(confirm chan amqp.Confirmation) chan amqp.Confirmation
	NotifyReturn(r chan amqp.Return) chan amqp.Return
}

// consumerChannelOpener opens an additional channel from the same connection.
// Publishing and consuming must not share a channel: the publisher channel is
// in confirm mode and is written from Publish, while every Subscribe goroutine
// needs its own delivery stream.
type consumerChannelOpener func() (RabbitChannel, error)

// rabbitConn is the narrow connection seam needed to open fresh channels and
// redial after a broker restart or TCP drop.
type rabbitConn interface {
	Channel() (RabbitChannel, error)
	IsClosed() bool
	Close() error
}

type amqpConnAdapter struct{ *amqp.Connection }

func (a amqpConnAdapter) Channel() (RabbitChannel, error) { return a.Connection.Channel() }

// The production channel must satisfy the confirm surface. Without this
// assertion a signature drift compiles fine and silently disables publisher
// confirms at runtime, which is exactly how CORE-01 went unnoticed.
var _ confirmChannel = (*amqp.Channel)(nil)

// The adapter also depends on basic.qos being available on the real channel.
var _ RabbitChannel = (*amqp.Channel)(nil)

// HintSubscriber is implemented by adapters that can give every live consumer
// its own transient queue. Policy invalidation hints must not be competing
// work-queue messages.
type HintSubscriber interface {
	SubscribeHint(ctx context.Context, topic, instance string, handler Handler) error
}

// DefaultRetryDelays follows the bounded backoff selected in ADR-0011.
// The schedule is owned by retrypolicy; this adapter only materializes it.
var DefaultRetryDelays = retrypolicy.TransportDelays()

// RetryDelaysFromEnv lets deployments shorten or extend the schedule without
// changing code. Values are comma-separated milliseconds.
func RetryDelaysFromEnv() []time.Duration {
	raw := os.Getenv("MQ_RETRY_DELAYS_MS")
	if raw == "" {
		return append([]time.Duration(nil), DefaultRetryDelays...)
	}
	var delays []time.Duration
	for _, part := range strings.Split(raw, ",") {
		ms, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || ms < 0 {
			continue
		}
		delays = append(delays, time.Duration(ms)*time.Millisecond)
	}
	if len(delays) == 0 {
		return append([]time.Duration(nil), DefaultRetryDelays...)
	}
	return delays
}

// RabbitMQQueue publishes with producer confirms and consumes work queues
// with bounded redelivery into retry queues and a dead-letter queue.
//
// Channel ownership is explicit:
//   - ch is the single publisher channel. It is in confirm mode and every
//     write to it is serialized by publishMu.
//   - each Subscribe/SubscribeHint call owns a separate consumer channel so a
//     delivery stream never contends with publishing.
type RabbitMQQueue struct {
	ch   RabbitChannel
	conn io.Closer
	mu   sync.Mutex

	closing bool

	confirm        confirmChannel
	confirms       chan amqp.Confirmation
	returns        chan amqp.Return
	confirmTimeout time.Duration
	retryDelays    []time.Duration
	exchangeReady  bool
	prefetch       int

	// reconnectDelays is the bounded wait schedule applied when a consumer
	// channel is lost. Unacked messages stay with the broker, so waiting is
	// harmless; reconnecting in a tight loop against a restarting broker is not.
	reconnectDelays []time.Duration

	// publishMu serializes confirmed publishes so that exactly one
	// confirmation is outstanding at a time and the notification received
	// while holding the lock belongs to the current message.
	publishMu sync.Mutex
	// staleConfirms counts publishes whose confirmation never arrived in
	// time. A late confirmation for such a publish must not be attributed to
	// a later one, so it is skipped instead. Guarded by publishMu.
	staleConfirms int

	// openConsumer opens a fresh channel from the current connection (redialing
	// when dial is configured and the connection dropped). It is nil when the
	// queue was built around an injected channel (tests, embedding), in which
	// case consumers share ch.
	openConsumer consumerChannelOpener
	dial         func() (rabbitConn, error)
	activeConn   rabbitConn
	consumers    []RabbitChannel
	wg           sync.WaitGroup
}

func NewRabbitMQQueue(url string) (*RabbitMQQueue, error) {
	dialFn := func() (rabbitConn, error) {
		c, err := amqp.Dial(url)
		if err != nil {
			return nil, err
		}
		return amqpConnAdapter{c}, nil
	}
	conn, err := dialFn()
	if err != nil {
		return nil, fmt.Errorf("mq: dial rabbitmq: %w", err)
	}
	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("mq: open rabbitmq channel: %w", err)
	}
	q := NewRabbitMQQueueWithChannel(ch, conn)
	q.dial = dialFn
	q.activeConn = conn
	// Consumers get their own channels; when the underlying connection drops
	// (TCP reset, broker restart), openConsumerWithRedial dials a fresh
	// connection and rebuilds both publisher and consumer channels.
	q.openConsumer = q.openConsumerWithRedial
	if raw := os.Getenv("MQ_PUBLISH_CONFIRM_TIMEOUT"); raw != "" {
		if timeout, err := time.ParseDuration(raw); err == nil {
			q.SetConfirmTimeout(timeout)
		}
	}
	if raw := os.Getenv("MQ_PREFETCH_COUNT"); raw != "" {
		if count, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
			q.SetPrefetchCount(count)
		}
	}
	if err := q.ensureExchange(); err != nil {
		_ = q.Close()
		return nil, err
	}
	return q, nil
}

// openConsumerWithRedial opens a consumer channel on the active connection,
// redialing the broker if the connection was closed.
func (q *RabbitMQQueue) openConsumerWithRedial() (RabbitChannel, error) {
	q.mu.Lock()
	conn := q.activeConn
	closing := q.closing
	q.mu.Unlock()
	if closing {
		return nil, fmt.Errorf("mq: rabbitmq queue closed")
	}
	if conn != nil && !conn.IsClosed() {
		if ch, err := conn.Channel(); err == nil {
			return ch, nil
		}
	}
	if err := q.redial(); err != nil {
		return nil, err
	}
	q.mu.Lock()
	conn = q.activeConn
	q.mu.Unlock()
	if conn == nil {
		return nil, fmt.Errorf("mq: rabbitmq connection unavailable")
	}
	return conn.Channel()
}

// redial replaces a closed AMQP connection and publisher channel using q.dial.
// Serialized by publishMu so in-flight publishes never race with channel swap.
func (q *RabbitMQQueue) redial() error {
	q.publishMu.Lock()
	defer q.publishMu.Unlock()

	q.mu.Lock()
	if q.closing {
		q.mu.Unlock()
		return fmt.Errorf("mq: rabbitmq queue closed")
	}
	if q.activeConn != nil && !q.activeConn.IsClosed() {
		// Another goroutine already redialed and installed a live connection.
		q.mu.Unlock()
		return nil
	}
	dial := q.dial
	oldCh := q.ch
	oldConn := q.conn
	q.mu.Unlock()

	if dial == nil {
		return fmt.Errorf("mq: rabbitmq dialer not configured")
	}
	newConn, err := dial()
	if err != nil {
		return fmt.Errorf("mq: redial rabbitmq: %w", err)
	}
	newCh, err := newConn.Channel()
	if err != nil {
		_ = newConn.Close()
		return fmt.Errorf("mq: open rabbitmq channel after redial: %w", err)
	}
	var nextConfirm confirmChannel
	nextConfirms := make(chan amqp.Confirmation, 256)
	nextReturns := make(chan amqp.Return, 64)
	if cc, ok := newCh.(confirmChannel); ok {
		if err := cc.Confirm(false); err == nil {
			nextConfirm = cc
			nextConfirms = cc.NotifyPublish(nextConfirms)
			nextReturns = cc.NotifyReturn(nextReturns)
		}
	}

	q.mu.Lock()
	if q.closing {
		q.mu.Unlock()
		_ = newCh.Close()
		_ = newConn.Close()
		return fmt.Errorf("mq: rabbitmq queue closed")
	}
	q.ch = newCh
	q.conn = newConn
	q.activeConn = newConn
	q.confirm = nextConfirm
	q.confirms = nextConfirms
	q.returns = nextReturns
	q.staleConfirms = 0
	q.exchangeReady = false
	q.mu.Unlock()

	if oldCh != nil {
		_ = oldCh.Close()
	}
	if oldConn != nil {
		_ = oldConn.Close()
	}
	return q.ensureExchange()
}

func NewRabbitMQQueueWithChannel(ch RabbitChannel, conn io.Closer) *RabbitMQQueue {
	q := &RabbitMQQueue{
		ch: ch, conn: conn, confirmTimeout: 5 * time.Second,
		retryDelays:     append([]time.Duration(nil), DefaultRetryDelays...),
		confirms:        make(chan amqp.Confirmation, 256),
		returns:         make(chan amqp.Return, 64),
		prefetch:        defaultPrefetch,
		reconnectDelays: defaultReconnectDelays(),
	}
	cc, ok := ch.(confirmChannel)
	if !ok {
		return q
	}
	if err := cc.Confirm(false); err != nil {
		return q
	}
	// Register the notification streams exactly once for the channel's whole
	// lifetime. amqp091-go keeps every listener until the channel closes, so
	// registering per publish leaks listeners and stalls the dispatch loop
	// once their buffers are never drained.
	q.confirm = cc
	q.confirms = cc.NotifyPublish(q.confirms)
	q.returns = cc.NotifyReturn(q.returns)
	return q
}

// SetRetryDelays configures the bounded backoff queues. Call before Subscribe.
func (q *RabbitMQQueue) SetRetryDelays(delays ...time.Duration) {
	if len(delays) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.retryDelays = append([]time.Duration(nil), delays...)
}

func (q *RabbitMQQueue) SetConfirmTimeout(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.confirmTimeout = timeout
}

// SetPrefetchCount bounds unacknowledged deliveries per consumer channel.
// Call before Subscribe. Non-positive values are ignored so a mistyped
// environment variable cannot disable flow control.
func (q *RabbitMQQueue) SetPrefetchCount(count int) {
	if count <= 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prefetch = count
}

func (q *RabbitMQQueue) prefetchCount() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.prefetch <= 0 {
		return defaultPrefetch
	}
	return q.prefetch
}

func (q *RabbitMQQueue) isClosing() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.closing
}

// hasConsumerOpener reports whether lost consumer channels can be replaced.
func (q *RabbitMQQueue) hasConsumerOpener() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.openConsumer != nil
}

func (q *RabbitMQQueue) confirmWait() time.Duration {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.confirmTimeout <= 0 {
		return 5 * time.Second
	}
	return q.confirmTimeout
}

func (q *RabbitMQQueue) ensureExchange() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.exchangeReady {
		return nil
	}
	if err := q.ch.ExchangeDeclare(rabbitExchange, "direct", true, false, false, false, nil); err != nil {
		return fmt.Errorf("mq: declare exchange %s: %w", rabbitExchange, err)
	}
	if err := q.ch.ExchangeDeclare(rabbitDLX, "direct", true, false, false, false, nil); err != nil {
		return fmt.Errorf("mq: declare exchange %s: %w", rabbitDLX, err)
	}
	if _, err := q.ch.QueueDeclare(rabbitDeadQueue, true, false, false, false, nil); err != nil {
		return fmt.Errorf("mq: declare queue %s: %w", rabbitDeadQueue, err)
	}
	if err := q.ch.QueueBind(rabbitDeadQueue, "dead", rabbitDLX, false, nil); err != nil {
		return fmt.Errorf("mq: bind queue %s: %w", rabbitDeadQueue, err)
	}
	q.exchangeReady = true
	return nil
}

func (q *RabbitMQQueue) Publish(ctx context.Context, topic string, event Event) error {
	if topic == "" {
		return fmt.Errorf("mq: publish topic required")
	}
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	msg := amqp.Publishing{
		DeliveryMode: amqp.Persistent,
		ContentType:  "application/json",
		MessageId:    event.ID,
		Timestamp:    event.OccurredAt,
		Body:         body,
	}
	err = q.publishOnce(ctx, topic, msg)
	if err != nil && q.canRedial() {
		if redialErr := q.redial(); redialErr == nil {
			return q.publishOnce(ctx, topic, msg)
		}
	}
	return err
}

func (q *RabbitMQQueue) canRedial() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return !q.closing && q.dial != nil && (q.activeConn == nil || q.activeConn.IsClosed())
}

func (q *RabbitMQQueue) publishOnce(ctx context.Context, topic string, msg amqp.Publishing) error {
	if err := q.ensureExchange(); err != nil {
		return err
	}
	q.mu.Lock()
	ch := q.ch
	hasConfirm := q.confirm != nil
	q.mu.Unlock()
	// mandatory=true makes an unroutable event observable via NotifyReturn.
	if !hasConfirm {
		return ch.PublishWithContext(ctx, rabbitExchange, topic, false, false, msg)
	}
	return q.publishConfirmed(ctx, topic, msg)
}

func (q *RabbitMQQueue) publishConfirmed(ctx context.Context, topic string, msg amqp.Publishing) error {
	// Publishing is serialized: one confirmation outstanding at a time keeps
	// the shared NotifyPublish stream attributable to the message just sent.
	q.publishMu.Lock()
	defer q.publishMu.Unlock()

	// Skip confirmations belonging to earlier publishes that timed out; they
	// must never be read as an ack for this message.
	for q.staleConfirms > 0 {
		select {
		case _, ok := <-q.confirms:
			if !ok {
				return fmt.Errorf("mq: publisher confirm channel closed")
			}
			q.staleConfirms--
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	timeout := q.confirmWait()
	// mandatory=true makes an unroutable event observable via NotifyReturn.
	if err := q.ch.PublishWithContext(ctx, rabbitExchange, topic, true, false, msg); err != nil {
		return err
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			q.staleConfirms++
			return ctx.Err()
		case ret := <-q.returns:
			if !sameEvent(ret, msg) {
				continue // a return left over from an earlier publish
			}
			q.staleConfirms++
			return fmt.Errorf("mq: broker returned unroutable event %s (key %s)", ret.MessageId, ret.RoutingKey)
		case ack, ok := <-q.confirms:
			if !ok {
				q.staleConfirms++
				return fmt.Errorf("mq: publisher confirm channel closed")
			}
			if !ack.Ack {
				return fmt.Errorf("mq: broker nacked event %s", msg.MessageId)
			}
			// basic.return is delivered before the confirm; drain every queued
			// return so a mandatory unroutable message is never treated as
			// delivered, even when a stale return sits in front of it.
			for {
				select {
				case ret := <-q.returns:
					if sameEvent(ret, msg) {
						return fmt.Errorf("mq: broker returned unroutable event %s (key %s)", ret.MessageId, ret.RoutingKey)
					}
				default:
					return nil
				}
			}
		case <-timer.C:
			q.staleConfirms++
			return fmt.Errorf("mq: publisher confirm timeout for event %s", msg.MessageId)
		}
	}
}

// sameEvent reports whether a returned message belongs to msg. The adapter
// only publishes with mandatory=true from one goroutine at a time, so an
// empty MessageId cannot be disambiguated and is treated as a match.
func sameEvent(ret amqp.Return, msg amqp.Publishing) bool {
	return msg.MessageId == "" || ret.MessageId == msg.MessageId
}

// consumerSpec names one delivery stream. Work consumers acknowledge only
// after a successful disposition and retry through the backoff queues; hint
// consumers only need the newest invalidation hint and drop failures.
type consumerSpec struct {
	topic    string
	group    string
	instance string
	hint     bool
	retry    bool
	handler  Handler
}

func (q *RabbitMQQueue) Subscribe(ctx context.Context, topic, group string, handler Handler) error {
	if topic == "" || group == "" {
		return fmt.Errorf("mq: rabbitmq topic/group required")
	}
	return q.consumeQueue(ctx, consumerSpec{topic: topic, group: group, handler: handler, retry: true})
}

// SubscribeHint gives each live auth instance its own exclusive, auto-delete
// queue. Losing a hint is safe because the authoritative DB version remains.
func (q *RabbitMQQueue) SubscribeHint(ctx context.Context, topic, instance string, handler Handler) error {
	if topic == "" || instance == "" {
		return fmt.Errorf("mq: rabbitmq hint topic/instance required")
	}
	return q.consumeQueue(ctx, consumerSpec{topic: topic, instance: instance, hint: true, handler: handler})
}

// consumeQueue establishes the first subscription synchronously so topology
// failures reach the caller, then hands the delivery stream to a supervisor
// that replaces the channel when the broker closes it.
func (q *RabbitMQQueue) consumeQueue(ctx context.Context, spec consumerSpec) error {
	if err := q.ensureExchange(); err != nil {
		return err
	}
	ch, err := q.consumerChannel()
	if err != nil {
		return err
	}
	deliveries, err := q.startConsumer(ch, spec)
	if err != nil {
		q.releaseConsumerChannel(ch)
		return err
	}
	q.wg.Add(1)
	go func() {
		defer q.wg.Done()
		q.supervise(ctx, ch, deliveries, spec)
	}()
	return nil
}

// Wait blocks until every consumer supervisor has exited after its context is
// cancelled or the queue is closed.
func (q *RabbitMQQueue) Wait() { q.wg.Wait() }

// supervise drains one consumer channel and, when it closes, opens a
// replacement. A closed channel (connection drop, broker restart, consumer
// cancel) otherwise ends the subscription silently: the work queue keeps
// receiving messages that nobody consumes until the process is restarted.
func (q *RabbitMQQueue) supervise(ctx context.Context, ch RabbitChannel, deliveries <-chan amqp.Delivery, spec consumerSpec) {
	for {
		q.consume(ctx, ch, deliveries, spec.topic, spec.handler, spec.retry)
		if ctx.Err() != nil || q.isClosing() || !q.hasConsumerOpener() {
			// Injected channels (tests, embedding) cannot be replaced.
			return
		}
		q.releaseConsumerChannel(ch)
		next, nextDeliveries, ok := q.reconnect(ctx, spec)
		if !ok {
			return
		}
		ch, deliveries = next, nextDeliveries
	}
}

// reconnect retries opening a consumer channel until one is usable, the queue
// closes, or the caller cancels.
func (q *RabbitMQQueue) reconnect(ctx context.Context, spec consumerSpec) (RabbitChannel, <-chan amqp.Delivery, bool) {
	for attempt := 1; ; attempt++ {
		if !sleepCtx(ctx, q.reconnectDelay(attempt)) {
			return nil, nil, false
		}
		if q.isClosing() {
			return nil, nil, false
		}
		ch, err := q.consumerChannel()
		if err != nil {
			continue
		}
		deliveries, err := q.startConsumer(ch, spec)
		if err != nil {
			q.releaseConsumerChannel(ch)
			continue
		}
		return ch, deliveries, true
	}
}

func (q *RabbitMQQueue) reconnectDelay(attempt int) time.Duration {
	q.mu.Lock()
	delays := q.reconnectDelays
	q.mu.Unlock()
	if len(delays) == 0 {
		return time.Second
	}
	if attempt < 1 {
		attempt = 1
	}
	if attempt > len(delays) {
		attempt = len(delays)
	}
	if delay := delays[attempt-1]; delay > 0 {
		return delay
	}
	return 0
}

// defaultReconnectDelays is bounded backoff for a lost consumer channel.
func defaultReconnectDelays() []time.Duration {
	return []time.Duration{
		500 * time.Millisecond, time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second,
	}
}

// startConsumer declares the topology on ch and starts a delivery stream. It
// runs again on every reconnect so a replacement channel is bound exactly like
// the original one.
func (q *RabbitMQQueue) startConsumer(ch RabbitChannel, spec consumerSpec) (<-chan amqp.Delivery, error) {
	// Per-channel prefetch: each delivery stream gets its own flow control and
	// the confirm-mode publisher channel is never touched.
	if err := ch.Qos(q.prefetchCount(), 0, false); err != nil {
		return nil, fmt.Errorf("mq: set consumer prefetch: %w", err)
	}
	if spec.hint {
		return q.startHintConsumer(ch, spec)
	}
	return q.startWorkConsumer(ch, spec)
}

func (q *RabbitMQQueue) startWorkConsumer(ch RabbitChannel, spec consumerSpec) (<-chan amqp.Delivery, error) {
	q.declareRetryQueues(ch, spec.topic)
	queueName := "iam:" + spec.topic + ":" + spec.group
	// Work queues are declared without broker-side DLX arguments: RabbitMQ
	// cannot change those arguments on an existing queue, and a failed
	// redeclaration closes the channel. Retry/DLQ routing is driven explicitly
	// by the adapter, so this topology stays compatible with older queues.
	if _, err := ch.QueueDeclare(queueName, true, false, false, false, nil); err != nil {
		return nil, fmt.Errorf("mq: declare queue %s: %w", queueName, err)
	}
	if err := ch.QueueBind(queueName, spec.topic, rabbitExchange, false, nil); err != nil {
		return nil, fmt.Errorf("mq: bind queue %s: %w", queueName, err)
	}
	deliveries, err := ch.Consume(queueName, "", false, false, false, false, nil)
	if err != nil {
		return nil, fmt.Errorf("mq: consume %s: %w", queueName, err)
	}
	return deliveries, nil
}

func (q *RabbitMQQueue) startHintConsumer(ch RabbitChannel, spec consumerSpec) (<-chan amqp.Delivery, error) {
	queueName := "iam:" + spec.topic + ":hint:" + spec.instance
	if _, err := ch.QueueDeclare(queueName, false, true, true, false, nil); err != nil {
		return nil, fmt.Errorf("mq: declare hint queue %s: %w", queueName, err)
	}
	if err := ch.QueueBind(queueName, spec.topic, rabbitExchange, false, nil); err != nil {
		return nil, fmt.Errorf("mq: bind hint queue %s: %w", queueName, err)
	}
	deliveries, err := ch.Consume(queueName, "hint-"+spec.instance, false, false, false, false, nil)
	if err != nil {
		return nil, fmt.Errorf("mq: consume hint queue %s: %w", queueName, err)
	}
	return deliveries, nil
}

// consumerChannel returns a channel dedicated to one delivery stream. When the
// queue was built around an injected channel there is nothing to open and the
// caller shares the publisher channel.
func (q *RabbitMQQueue) consumerChannel() (RabbitChannel, error) {
	q.mu.Lock()
	open := q.openConsumer
	closing := q.closing
	q.mu.Unlock()
	if closing {
		return nil, fmt.Errorf("mq: rabbitmq queue closed")
	}
	if open == nil {
		return q.ch, nil
	}
	ch, err := open()
	if err != nil {
		return nil, fmt.Errorf("mq: open rabbitmq consumer channel: %w", err)
	}
	q.mu.Lock()
	if q.closing {
		q.mu.Unlock()
		_ = ch.Close()
		return nil, fmt.Errorf("mq: rabbitmq queue closed")
	}
	q.consumers = append(q.consumers, ch)
	q.mu.Unlock()
	return ch, nil
}

// releaseConsumerChannel closes a consumer channel that failed to set up so a
// broken subscription does not leak a broker channel.
func (q *RabbitMQQueue) releaseConsumerChannel(ch RabbitChannel) {
	if ch == q.ch {
		return
	}
	q.mu.Lock()
	for i, c := range q.consumers {
		if c == ch {
			q.consumers = append(q.consumers[:i], q.consumers[i+1:]...)
			break
		}
	}
	q.mu.Unlock()
	_ = ch.Close()
}

var _ HintSubscriber = (*RabbitMQQueue)(nil)

func (q *RabbitMQQueue) declareRetryQueues(ch RabbitChannel, topic string) {
	q.mu.Lock()
	delays := append([]time.Duration(nil), q.retryDelays...)
	q.mu.Unlock()
	for i, delay := range delays {
		name := retryQueueName(topic, i, delay)
		_, err := ch.QueueDeclare(name, true, false, false, false, amqp.Table{
			"x-message-ttl":             int64(delay / time.Millisecond),
			"x-dead-letter-exchange":    rabbitExchange,
			"x-dead-letter-routing-key": topic,
		})
		if err != nil {
			continue // publish-time confirms still surface topology failures
		}
		_ = ch.QueueBind(name, name, rabbitExchange, false, nil)
	}
}

// retryQueueName embeds the TTL so changing the configured backoff creates a
// new queue instead of colliding with an existing queue's immutable arguments.
func retryQueueName(topic string, attempt int, delay time.Duration) string {
	return fmt.Sprintf("iam:%s:retry:%d-%dms", topic, attempt, delay/time.Millisecond)
}

func (q *RabbitMQQueue) consume(ctx context.Context, ch RabbitChannel, deliveries <-chan amqp.Delivery, topic string, handler Handler, retry bool) {
	for {
		select {
		case <-ctx.Done():
			return
		case delivery, ok := <-deliveries:
			if !ok {
				return
			}
			q.handleDelivery(ctx, ch, delivery, topic, handler, retry)
		}
	}
}

// handleDelivery settles exactly one delivery. It acknowledges only once the
// message is known to be safe: handled, copied to the next retry queue, or
// copied to the dead-letter queue. When that copy cannot be written the
// delivery is requeued, because the broker still holds the only remaining one.
func (q *RabbitMQQueue) handleDelivery(ctx context.Context, ch RabbitChannel, delivery amqp.Delivery, topic string, handler Handler, retry bool) {
	var event Event
	if err := json.Unmarshal(delivery.Body, &event); err != nil {
		if !retry {
			_ = ch.Nack(delivery.DeliveryTag, false, false)
			return
		}
		settleDelivery(ch, delivery, q.toDeadLetter(ctx, ch, delivery, "invalid envelope", err.Error()))
		return
	}
	if err := handler(ctx, event); err != nil {
		if !retry {
			_ = ch.Nack(delivery.DeliveryTag, false, false)
			return
		}
		settleDelivery(ch, delivery, q.dispose(ctx, ch, delivery, topic, "handler failed", err.Error()))
		return
	}
	_ = ch.Ack(delivery.DeliveryTag, false)
}

// settleDelivery acks a delivery whose disposition succeeded and requeues it
// when no durable copy was written. Requeue is deliberate: an unavailable DLQ
// delays the poison message instead of dropping it.
func settleDelivery(ch RabbitChannel, delivery amqp.Delivery, disposition error) {
	if disposition == nil {
		_ = ch.Ack(delivery.DeliveryTag, false)
		return
	}
	_ = ch.Nack(delivery.DeliveryTag, false, true)
}

// dispose routes a failed message to the next bounded retry queue or the DLQ.
// The returned error means neither copy was accepted, so the caller must not
// acknowledge the original delivery. Republishing happens on the consumer
// channel: the publisher channel is in confirm mode and every write to it must
// stay serialized and paired with a confirmation.
func (q *RabbitMQQueue) dispose(ctx context.Context, ch RabbitChannel, delivery amqp.Delivery, topic, reason, detail string) error {
	attempt := retryAttempt(delivery.Headers) + 1
	q.mu.Lock()
	delays := append([]time.Duration(nil), q.retryDelays...)
	q.mu.Unlock()
	max := len(delays)
	headers := amqp.Table{}
	for k, v := range delivery.Headers {
		headers[k] = v
	}
	headers["x-retry-attempt"] = int32(attempt)
	headers["x-failure-reason"] = reason
	headers["x-failure-detail"] = detail
	publishing := amqp.Publishing{
		Headers: headers, DeliveryMode: amqp.Persistent,
		ContentType: delivery.ContentType, MessageId: delivery.MessageId,
		Timestamp: delivery.Timestamp, Body: delivery.Body,
	}
	if attempt <= max {
		key := retryQueueName(topic, attempt-1, delays[attempt-1])
		if err := ch.PublishWithContext(ctx, "", key, false, false, publishing); err == nil {
			return nil
		}
	}
	return q.toDeadLetter(ctx, ch, delivery, reason, detail)
}

// toDeadLetter isolates a poison message or an exhausted retry immediately.
// The error is returned so the caller can tell an isolated message from one
// that would be lost by acknowledging it.
func (q *RabbitMQQueue) toDeadLetter(ctx context.Context, ch RabbitChannel, delivery amqp.Delivery, reason, detail string) error {
	headers := amqp.Table{}
	for k, v := range delivery.Headers {
		headers[k] = v
	}
	headers["x-failure-reason"] = reason
	headers["x-failure-detail"] = detail
	publishing := amqp.Publishing{
		Headers: headers, DeliveryMode: amqp.Persistent,
		ContentType: delivery.ContentType, MessageId: delivery.MessageId,
		Timestamp: delivery.Timestamp, Body: delivery.Body,
	}
	if err := ch.PublishWithContext(ctx, rabbitDLX, "dead", false, false, publishing); err != nil {
		return fmt.Errorf("mq: dead-letter event %s: %w", delivery.MessageId, err)
	}
	return nil
}

func retryAttempt(headers amqp.Table) int {
	switch v := headers["x-retry-attempt"].(type) {
	case int32:
		return int(v)
	case int64:
		return int(v)
	case int:
		return v
	case uint8:
		return int(v)
	default:
		return 0
	}
}

// sleepCtx waits for d unless the caller cancels first. A non-positive d only
// re-checks ctx. Adapters share it for reconnects and dead-letter retries.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if err := ctx.Err(); err != nil {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (q *RabbitMQQueue) Close() error {
	q.mu.Lock()
	if q.closing {
		q.mu.Unlock()
		return nil
	}
	q.closing = true
	consumers := q.consumers
	q.consumers = nil
	q.mu.Unlock()
	var errs []error
	for _, ch := range consumers {
		if err := ch.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := q.ch.Close(); err != nil {
		errs = append(errs, err)
	}
	if q.conn != nil {
		if err := q.conn.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("mq: close rabbitmq: %v", errs)
	}
	return nil
}

var (
	_ Queue   = (*RabbitMQQueue)(nil)
	_ Drainer = (*RabbitMQQueue)(nil)
)
