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

// RabbitChannel is the minimal *amqp.Channel surface used by the adapter.
type RabbitChannel interface {
	ExchangeDeclare(name, kind string, durable, autoDelete, internal, noWait bool, args amqp.Table) error
	PublishWithContext(ctx context.Context, exchange, key string, mandatory, immediate bool, msg amqp.Publishing) error
	QueueDeclare(name string, durable, autoDelete, exclusive, noWait bool, args amqp.Table) (amqp.Queue, error)
	QueueBind(name, key, exchange string, noWait bool, args amqp.Table) error
	Consume(queue, consumer string, autoAck, exclusive, noLocal, noWait bool, args amqp.Table) (<-chan amqp.Delivery, error)
	Ack(tag uint64, multiple bool) error
	Nack(tag uint64, multiple, requeue bool) error
	Close() error
}

// confirmChannel is optional so existing in-memory test channels remain valid.
type confirmChannel interface {
	Confirm(noWait bool) error
	NotifyPublish(confirm chan amqp.Confirmation, noWait bool) chan amqp.Confirmation
	NotifyReturn(r chan amqp.Return, noWait bool) chan amqp.Return
}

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
type RabbitMQQueue struct {
	ch      RabbitChannel
	conn    io.Closer
	mu      sync.Mutex
	closing bool

	confirm        confirmChannel
	confirmTimeout time.Duration
	retryDelays    []time.Duration
	exchangeReady  bool
}

func NewRabbitMQQueue(url string) (*RabbitMQQueue, error) {
	conn, err := amqp.Dial(url)
	if err != nil {
		return nil, fmt.Errorf("mq: dial rabbitmq: %w", err)
	}
	ch, err := conn.Channel()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("mq: open rabbitmq channel: %w", err)
	}
	q := NewRabbitMQQueueWithChannel(ch, conn)
	if raw := os.Getenv("MQ_PUBLISH_CONFIRM_TIMEOUT"); raw != "" {
		if timeout, err := time.ParseDuration(raw); err == nil {
			q.SetConfirmTimeout(timeout)
		}
	}
	if err := q.ensureExchange(); err != nil {
		_ = q.Close()
		return nil, err
	}
	return q, nil
}

func NewRabbitMQQueueWithChannel(ch RabbitChannel, conn io.Closer) *RabbitMQQueue {
	q := &RabbitMQQueue{
		ch: ch, conn: conn, confirmTimeout: 5 * time.Second,
		retryDelays: append([]time.Duration(nil), DefaultRetryDelays...),
	}
	if cc, ok := ch.(confirmChannel); ok {
		if err := cc.Confirm(false); err == nil {
			q.confirm = cc
		}
	}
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
	if timeout > 0 {
		q.confirmTimeout = timeout
	}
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
	if err := q.ensureExchange(); err != nil {
		return err
	}
	// Identity and time belong to the envelope produced by NewEvent; the
	// transport only maps them onto AMQP fields.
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
	// mandatory=true makes an unroutable event observable via NotifyReturn.
	if q.confirm == nil {
		return q.ch.PublishWithContext(ctx, rabbitExchange, topic, false, false, msg)
	}
	return q.publishConfirmed(ctx, topic, msg)
}

func (q *RabbitMQQueue) publishConfirmed(ctx context.Context, topic string, msg amqp.Publishing) error {
	confirmed := make(chan amqp.Confirmation, 1)
	returned := make(chan amqp.Return, 1)
	q.confirm.NotifyPublish(confirmed, false)
	q.confirm.NotifyReturn(returned, false)
	if err := q.ch.PublishWithContext(ctx, rabbitExchange, topic, true, false, msg); err != nil {
		return err
	}
	timer := time.NewTimer(q.confirmTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ret := <-returned:
			return fmt.Errorf("mq: broker returned unroutable event %s (key %s)", ret.MessageId, ret.RoutingKey)
		case ack, ok := <-confirmed:
			if !ok {
				return fmt.Errorf("mq: publisher confirm channel closed")
			}
			if !ack.Ack {
				return fmt.Errorf("mq: broker nacked event %s", msg.MessageId)
			}
			// basic.return is delivered before the confirm; check once more so a
			// mandatory unroutable message is never treated as delivered.
			select {
			case ret := <-returned:
				return fmt.Errorf("mq: broker returned unroutable event %s (key %s)", ret.MessageId, ret.RoutingKey)
			default:
				return nil
			}
		case <-timer.C:
			return fmt.Errorf("mq: publisher confirm timeout for event %s", msg.MessageId)
		}
	}
}

func (q *RabbitMQQueue) Subscribe(ctx context.Context, topic, group string, handler Handler) error {
	if topic == "" || group == "" {
		return fmt.Errorf("mq: rabbitmq topic/group required")
	}
	if err := q.ensureExchange(); err != nil {
		return err
	}
	q.declareRetryQueues(topic)
	queueName := "iam:" + topic + ":" + group
	// Work queues are declared without broker-side DLX arguments: RabbitMQ
	// cannot change those arguments on an existing queue, and a failed
	// redeclaration closes the channel. Retry/DLQ routing is driven explicitly
	// by the adapter, so this topology stays compatible with older queues.
	if _, err := q.ch.QueueDeclare(queueName, true, false, false, false, nil); err != nil {
		return fmt.Errorf("mq: declare queue %s: %w", queueName, err)
	}
	if err := q.ch.QueueBind(queueName, topic, rabbitExchange, false, nil); err != nil {
		return fmt.Errorf("mq: bind queue %s: %w", queueName, err)
	}
	deliveries, err := q.ch.Consume(queueName, "", false, false, false, false, nil)
	if err != nil {
		return fmt.Errorf("mq: consume %s: %w", queueName, err)
	}
	go q.consume(ctx, deliveries, topic, handler, true)
	return nil
}

// SubscribeHint gives each live auth instance its own exclusive, auto-delete
// queue. Losing a hint is safe because the authoritative DB version remains.
func (q *RabbitMQQueue) SubscribeHint(ctx context.Context, topic, instance string, handler Handler) error {
	if topic == "" || instance == "" {
		return fmt.Errorf("mq: rabbitmq hint topic/instance required")
	}
	if err := q.ensureExchange(); err != nil {
		return err
	}
	queueName := "iam:" + topic + ":hint:" + instance
	if _, err := q.ch.QueueDeclare(queueName, false, true, true, false, nil); err != nil {
		return fmt.Errorf("mq: declare hint queue %s: %w", queueName, err)
	}
	if err := q.ch.QueueBind(queueName, topic, rabbitExchange, false, nil); err != nil {
		return fmt.Errorf("mq: bind hint queue %s: %w", queueName, err)
	}
	deliveries, err := q.ch.Consume(queueName, "hint-"+instance, false, false, false, false, nil)
	if err != nil {
		return fmt.Errorf("mq: consume hint queue %s: %w", queueName, err)
	}
	go q.consume(ctx, deliveries, topic, handler, false)
	return nil
}

var _ HintSubscriber = (*RabbitMQQueue)(nil)

func (q *RabbitMQQueue) declareRetryQueues(topic string) {
	q.mu.Lock()
	delays := append([]time.Duration(nil), q.retryDelays...)
	q.mu.Unlock()
	for i, delay := range delays {
		name := retryQueueName(topic, i, delay)
		_, err := q.ch.QueueDeclare(name, true, false, false, false, amqp.Table{
			"x-message-ttl":             int64(delay / time.Millisecond),
			"x-dead-letter-exchange":    rabbitExchange,
			"x-dead-letter-routing-key": topic,
		})
		if err != nil {
			continue // publish-time confirms still surface topology failures
		}
		_ = q.ch.QueueBind(name, name, rabbitExchange, false, nil)
	}
}

// retryQueueName embeds the TTL so changing the configured backoff creates a
// new queue instead of colliding with an existing queue's immutable arguments.
func retryQueueName(topic string, attempt int, delay time.Duration) string {
	return fmt.Sprintf("iam:%s:retry:%d-%dms", topic, attempt, delay/time.Millisecond)
}

func (q *RabbitMQQueue) consume(ctx context.Context, deliveries <-chan amqp.Delivery, topic string, handler Handler, retry bool) {
	for {
		select {
		case <-ctx.Done():
			return
		case delivery, ok := <-deliveries:
			if !ok {
				return
			}
			var event Event
			if err := json.Unmarshal(delivery.Body, &event); err != nil {
				if retry {
					q.toDeadLetter(ctx, delivery, "invalid envelope", err.Error())
					_ = q.ch.Ack(delivery.DeliveryTag, false)
				} else {
					_ = q.ch.Nack(delivery.DeliveryTag, false, false)
				}
				continue
			}
			if err := handler(ctx, event); err != nil {
				if retry {
					q.dispose(ctx, delivery, topic, "handler failed", err.Error())
					_ = q.ch.Ack(delivery.DeliveryTag, false)
				} else {
					_ = q.ch.Nack(delivery.DeliveryTag, false, false)
				}
				continue
			}
			_ = q.ch.Ack(delivery.DeliveryTag, false)
		}
	}
}

// dispose routes a failed message to the next bounded retry queue or the DLQ.
// The original delivery is acknowledged only after the copy is accepted;
// there is no unbounded immediate requeue.
func (q *RabbitMQQueue) dispose(ctx context.Context, delivery amqp.Delivery, topic, reason, detail string) {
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
		if err := q.ch.PublishWithContext(ctx, "", key, false, false, publishing); err == nil {
			return
		}
	}
	q.toDeadLetter(ctx, delivery, reason, detail)
}

// toDeadLetter isolates a poison message or an exhausted retry immediately.
func (q *RabbitMQQueue) toDeadLetter(ctx context.Context, delivery amqp.Delivery, reason, detail string) {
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
	_ = q.ch.PublishWithContext(ctx, rabbitDLX, "dead", false, false, publishing)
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

func (q *RabbitMQQueue) Close() error {
	q.mu.Lock()
	if q.closing {
		q.mu.Unlock()
		return nil
	}
	q.closing = true
	q.mu.Unlock()
	var errs []error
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

var _ Queue = (*RabbitMQQueue)(nil)
