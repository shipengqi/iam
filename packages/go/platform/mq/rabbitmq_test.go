package mq

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

// fakeRabbitChannel models *amqp.Channel. NotifyPublish/NotifyReturn take a
// single argument on purpose: the adapter must match amqp091-go's real
// signatures or the confirm path silently disables itself (CORE-01).
type fakeRabbitChannel struct {
	mu sync.Mutex

	published       []amqp.Publishing
	routingKeys     []string
	attempts        []string // "exchange|key" for every publish attempt, failed or not
	acks            []uint64
	nacks           []uint64
	nackRequeue     []bool
	qosCalls        int
	prefetch        int
	declared        string
	bound           string
	exchange        string
	publishExchange string
	declaredFlags   map[string]bool
	consumeCalls    int
	consumedQueue   string

	confirmed  chan amqp.Confirmation
	returned   chan amqp.Return
	deliveries chan amqp.Delivery // buffered so a test can enqueue before Subscribe drains it

	confirmNack   bool
	returnMessage bool
	manualConfirm bool
	declareErr    error
	qosErr        error
	// publishErr lets a test fail specific republishes (retry queue, DLX) so
	// the adapter's failure disposition can be observed.
	publishErr func(exchange, key string, msg amqp.Publishing) error

	confirmMode        bool
	notifyPublishCalls int
	notifyReturnCalls  int
	closeCount         int
}

func newFakeRabbitChannel() *fakeRabbitChannel {
	return &fakeRabbitChannel{
		deliveries:    make(chan amqp.Delivery, 4),
		declaredFlags: map[string]bool{},
		confirmed:     make(chan amqp.Confirmation, 256),
		returned:      make(chan amqp.Return, 64),
	}
}

// deliveries is buffered so a test can enqueue before Subscribe drains it.
func (f *fakeRabbitChannel) ExchangeDeclare(name, _ string, _, _, _, _ bool, _ amqp.Table) error {
	f.mu.Lock()
	f.exchange = name
	f.mu.Unlock()
	return nil
}

func (f *fakeRabbitChannel) Confirm(noWait bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmMode = !noWait
	return nil
}

func (f *fakeRabbitChannel) NotifyPublish(confirm chan amqp.Confirmation) chan amqp.Confirmation {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmed = confirm
	f.notifyPublishCalls++
	return confirm
}

func (f *fakeRabbitChannel) NotifyReturn(r chan amqp.Return) chan amqp.Return {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.returned = r
	f.notifyReturnCalls++
	return r
}

func (f *fakeRabbitChannel) PublishWithContext(_ context.Context, exchange, key string, mandatory, _ bool, msg amqp.Publishing) error {
	f.mu.Lock()
	f.attempts = append(f.attempts, exchange+"|"+key)
	fail := f.publishErr
	f.mu.Unlock()
	if fail != nil {
		if err := fail(exchange, key, msg); err != nil {
			return err
		}
	}

	f.mu.Lock()
	f.published = append(f.published, msg)
	f.routingKeys = append(f.routingKeys, key)
	f.publishExchange = exchange
	confirm, ret := f.confirmed, f.returned
	manual, nack, retMsg := f.manualConfirm, f.confirmNack, f.returnMessage
	f.mu.Unlock()

	// Only confirmed publishes to the work exchange produce notifications;
	// retry/DLQ republishes are non-mandatory and go through another channel.
	if exchange != rabbitExchange || msg.MessageId == "" || !mandatory {
		return nil
	}
	if retMsg {
		select {
		case ret <- amqp.Return{MessageId: msg.MessageId, RoutingKey: key}:
		default:
		}
		return nil
	}
	if manual {
		return nil
	}
	select {
	case confirm <- amqp.Confirmation{DeliveryTag: 1, Ack: !nack}:
	default:
	}
	return nil
}

func (f *fakeRabbitChannel) QueueDeclare(name string, durable, autoDelete, exclusive, _ bool, _ amqp.Table) (amqp.Queue, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.declareErr != nil {
		return amqp.Queue{}, f.declareErr
	}
	f.declared = name
	f.declaredFlags["durable:"+name] = durable
	f.declaredFlags["autoDelete:"+name] = autoDelete
	f.declaredFlags["exclusive:"+name] = exclusive
	return amqp.Queue{Name: name}, nil
}

func (f *fakeRabbitChannel) QueueBind(name, key, _ string, _ bool, _ amqp.Table) error {
	f.mu.Lock()
	f.bound = name + "|" + key
	f.mu.Unlock()
	return nil
}

func (f *fakeRabbitChannel) Consume(queue, _ string, _, _, _, _ bool, _ amqp.Table) (<-chan amqp.Delivery, error) {
	f.mu.Lock()
	f.consumeCalls++
	f.consumedQueue = queue
	f.mu.Unlock()
	return f.deliveries, nil
}

func (f *fakeRabbitChannel) Qos(prefetchCount, _ int, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.qosCalls++
	f.prefetch = prefetchCount
	return f.qosErr
}

func (f *fakeRabbitChannel) Ack(tag uint64, _ bool) error {
	f.mu.Lock()
	f.acks = append(f.acks, tag)
	f.mu.Unlock()
	return nil
}

func (f *fakeRabbitChannel) Nack(tag uint64, _, requeue bool) error {
	f.mu.Lock()
	f.nacks = append(f.nacks, tag)
	f.nackRequeue = append(f.nackRequeue, requeue)
	f.mu.Unlock()
	return nil
}

func (f *fakeRabbitChannel) Close() error {
	f.mu.Lock()
	f.closeCount++
	f.mu.Unlock()
	return nil
}

func (f *fakeRabbitChannel) counts() (int, int, string, string, string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.acks), len(f.nacks), f.declared, f.bound, f.publishExchange, append([]string(nil), f.routingKeys...)
}

func (f *fakeRabbitChannel) set(fn func(*fakeRabbitChannel)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeRabbitChannel) snapshot() (published, confirms, returns, consumeCalls, closes int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.published), len(f.confirmed), len(f.returned), f.consumeCalls, f.closeCount
}

func (f *fakeRabbitChannel) registrations() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.notifyPublishCalls, f.notifyReturnCalls
}

func (f *fakeRabbitChannel) settleState() ([]uint64, []bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]uint64(nil), f.acks...), append([]bool(nil), f.nackRequeue...)
}

func (f *fakeRabbitChannel) qosState() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.qosCalls, f.prefetch
}

func (f *fakeRabbitChannel) publishAttempts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.attempts...)
}

// pushConfirm delivers a confirmation as the broker would, after the publish
// call has already returned.
func (f *fakeRabbitChannel) pushConfirm(tag uint64, ack bool) {
	f.mu.Lock()
	ch := f.confirmed
	f.mu.Unlock()
	ch <- amqp.Confirmation{DeliveryTag: tag, Ack: ack}
}

func (f *fakeRabbitChannel) pushReturn(ret amqp.Return) {
	f.mu.Lock()
	ch := f.returned
	f.mu.Unlock()
	ch <- ret
}

func noopHandler(context.Context, Event) error { return nil }

func TestRabbitMQPublish(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	event := Event{ID: "evt_1", Type: "audit.logged", TenantID: "t_1", Payload: json.RawMessage(`{"x":1}`)}
	if err := q.Publish(context.Background(), "audit", event); err != nil {
		t.Fatal(err)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if len(ch.published) != 1 || ch.routingKeys[0] != "audit" || ch.publishExchange != rabbitExchange {
		t.Fatalf("published=%d keys=%v exchange=%s", len(ch.published), ch.routingKeys, ch.publishExchange)
	}
	msg := ch.published[0]
	if msg.DeliveryMode != amqp.Persistent || msg.ContentType != "application/json" || msg.MessageId != "evt_1" {
		t.Fatalf("publishing = %+v", msg)
	}
	var decoded Event
	if err := json.Unmarshal(msg.Body, &decoded); err != nil || decoded.Type != "audit.logged" {
		t.Fatalf("body = %s, err = %v", msg.Body, err)
	}
}

// CORE-01 regression: the adapter must detect confirm support on a channel
// whose Notify* methods match amqp091-go, and confirmed publishes must carry
// mandatory=true so unroutable events are observable.
func TestRabbitMQEnablesConfirmsOnAmqpShapedChannel(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	if q.confirm == nil {
		t.Fatal("confirm-capable channel must enable publisher confirms")
	}
	ch.mu.Lock()
	confirmMode := ch.confirmMode
	ch.mu.Unlock()
	if !confirmMode {
		t.Fatal("Confirm(false) must put the channel into confirm mode")
	}
	if err := q.Publish(context.Background(), "audit", Event{ID: "evt_mandatory", TenantID: "t_1"}); err != nil {
		t.Fatal(err)
	}
	ch.mu.Lock()
	published := len(ch.published)
	ch.mu.Unlock()
	if published != 1 {
		t.Fatalf("published = %d", published)
	}
}

// CORE-01 regression: NotifyPublish/NotifyReturn are registered once per
// channel lifetime, not once per Publish. Registering per publish leaks a
// listener on every message and eventually stalls the channel dispatcher.
func TestRabbitMQConfirmsRegisteredOncePerChannel(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	const publishes = 25
	for i := 0; i < publishes; i++ {
		if err := q.Publish(context.Background(), "audit", Event{ID: "evt", TenantID: "t_1"}); err != nil {
			t.Fatalf("publish %d: %v", i, err)
		}
	}
	notifyPublish, notifyReturn := ch.registrations()
	if notifyPublish != 1 || notifyReturn != 1 {
		t.Fatalf("NotifyPublish calls = %d, NotifyReturn calls = %d; want exactly 1 each", notifyPublish, notifyReturn)
	}
	if _, pendingConfirms, _, _, _ := ch.snapshot(); pendingConfirms != 0 {
		t.Fatalf("confirmations left unread = %d", pendingConfirms)
	}
}

// Concurrent publishes share one channel; each must still be paired with its
// own confirmation and none may be lost.
func TestRabbitMQConcurrentPublishSerialized(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	const publishers = 32
	var wg sync.WaitGroup
	errs := make(chan error, publishers)
	for i := 0; i < publishers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- q.Publish(context.Background(), "audit", Event{ID: "evt_concurrent", TenantID: "t_1"})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent publish: %v", err)
		}
	}
	if _, pendingConfirms, _, _, _ := ch.snapshot(); pendingConfirms != 0 {
		t.Fatalf("unread confirmations = %d; publishing is not serialized", pendingConfirms)
	}
}

// A confirmation that arrives after its publish already timed out must not be
// read as the ack for the next message.
func TestRabbitMQLateConfirmNotAttributedToNextPublish(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	q.SetConfirmTimeout(30 * time.Millisecond)
	ch.set(func(f *fakeRabbitChannel) { f.manualConfirm = true })

	if err := q.Publish(context.Background(), "audit", Event{ID: "evt_slow", TenantID: "t_1"}); err == nil {
		t.Fatal("missing confirmation must time out")
	}
	// The broker confirms the timed-out publish late.
	ch.pushConfirm(1, true)

	ch.set(func(f *fakeRabbitChannel) { f.manualConfirm = false })
	if err := q.Publish(context.Background(), "audit", Event{ID: "evt_next", TenantID: "t_1"}); err != nil {
		t.Fatalf("publish after a late confirm: %v", err)
	}
	if _, pendingConfirms, _, _, _ := ch.snapshot(); pendingConfirms != 0 {
		t.Fatalf("unread confirmations = %d; a stale confirm was attributed to the next publish", pendingConfirms)
	}
}

// A return left over from an earlier publish must not fail an unrelated
// routable publish.
func TestRabbitMQStaleReturnIgnored(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	ch.pushReturn(amqp.Return{MessageId: "evt_old", RoutingKey: "audit"})
	if err := q.Publish(context.Background(), "audit", Event{ID: "evt_fresh", TenantID: "t_1"}); err != nil {
		t.Fatalf("stale return must not fail a routable publish: %v", err)
	}
}

func TestRabbitMQPublisherConfirmsAndReturns(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	if err := q.Publish(context.Background(), "audit", Event{ID: "evt_confirm", TenantID: "t_1"}); err != nil {
		t.Fatalf("confirmed publish: %v", err)
	}
	ch.set(func(f *fakeRabbitChannel) { f.confirmNack = true })
	if err := q.Publish(context.Background(), "audit", Event{ID: "evt_nack", TenantID: "t_1"}); err == nil {
		t.Fatal("broker nack must fail publish")
	}
	ch.set(func(f *fakeRabbitChannel) { f.confirmNack = false; f.returnMessage = true })
	if err := q.Publish(context.Background(), "audit", Event{ID: "evt_return", TenantID: "t_1"}); err == nil {
		t.Fatal("unroutable mandatory message must fail publish")
	}
}

func TestRabbitMQSubscribeRetryAndDLQ(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	q.SetRetryDelays(time.Hour) // one retry step, no immediate redelivery in the fake
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var handled []string
	var mu sync.Mutex
	err := q.Subscribe(ctx, "audit", "worker", func(_ context.Context, ev Event) error {
		mu.Lock()
		handled = append(handled, ev.Type)
		mu.Unlock()
		if ev.Type == "fail" {
			return context.Canceled
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	goodBody, _ := json.Marshal(Event{ID: "ok", Type: "ok"})
	failBody, _ := json.Marshal(Event{ID: "fail", Type: "fail"})
	ch.deliveries <- amqp.Delivery{DeliveryTag: 1, Body: goodBody}
	ch.deliveries <- amqp.Delivery{DeliveryTag: 2, Body: failBody}
	ch.deliveries <- amqp.Delivery{DeliveryTag: 3, Body: []byte("{")}

	deadline := time.Now().Add(2 * time.Second)
	for {
		acks, nacks, declared, bound, _, keys := ch.counts()
		if declared != "iam:audit:worker" || bound != "iam:audit:worker|audit" {
			t.Fatalf("declared=%q bound=%q", declared, bound)
		}
		hasRetry, hasDead := false, false
		for _, key := range keys {
			if key == "iam:audit:retry:0-3600000ms" {
				hasRetry = true
			}
			if key == "dead" {
				hasDead = true
			}
		}
		if acks == 3 && nacks == 0 && hasRetry && hasDead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("acks=%d nacks=%d keys=%v", acks, nacks, keys)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(handled) != 2 || handled[0] != "ok" || handled[1] != "fail" {
		t.Fatalf("handled = %v", handled)
	}
}

func TestRabbitMQHintQueueIsExclusive(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, ok := any(q).(HintSubscriber); !ok {
		t.Fatal("rabbit adapter must support per-instance hints")
	}
	if err := q.SubscribeHint(ctx, "policy", "auth-7", noopHandler); err != nil {
		t.Fatal(err)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.declared != "iam:policy:hint:auth-7" || ch.bound != "iam:policy:hint:auth-7|policy" {
		t.Fatalf("declared=%q bound=%q", ch.declared, ch.bound)
	}
	if !ch.declaredFlags["exclusive:"+ch.declared] || !ch.declaredFlags["autoDelete:"+ch.declared] {
		t.Fatalf("hint queue must be exclusive and auto-delete: %v", ch.declaredFlags)
	}
}

func TestRabbitMQSubscribeValidation(t *testing.T) {
	q := NewRabbitMQQueueWithChannel(newFakeRabbitChannel(), nil)
	if err := q.Subscribe(context.Background(), "", "worker", noopHandler); err == nil {
		t.Fatal("empty topic should fail")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
}

// CORE-01 regression: consumers must not share the confirm-mode publisher
// channel. Each Subscribe/SubscribeHint call opens its own channel, and the
// publisher channel never carries a Consume stream.
func TestRabbitMQConsumersGetDedicatedChannels(t *testing.T) {
	pub := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(pub, nil)

	var mu sync.Mutex
	var opened []*fakeRabbitChannel
	q.openConsumer = func() (RabbitChannel, error) {
		ch := newFakeRabbitChannel()
		mu.Lock()
		opened = append(opened, ch)
		mu.Unlock()
		return ch, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", noopHandler); err != nil {
		t.Fatal(err)
	}
	if err := q.Subscribe(ctx, "notification", "worker", noopHandler); err != nil {
		t.Fatal(err)
	}
	if err := q.SubscribeHint(ctx, "policy", "auth-1", noopHandler); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	openedCount := len(opened)
	mu.Unlock()
	if openedCount != 3 {
		t.Fatalf("consumer channels opened = %d; want one per subscription", openedCount)
	}

	if _, _, _, pubConsumes, _ := pub.snapshot(); pubConsumes != 0 {
		t.Fatalf("publisher channel consumed %d times; consumers must own their channel", pubConsumes)
	}

	q.mu.Lock()
	tracked := len(q.consumers)
	q.mu.Unlock()
	if tracked != 3 {
		t.Fatalf("tracked consumer channels = %d", tracked)
	}

	for i, ch := range opened {
		if _, _, _, consumes, _ := ch.snapshot(); consumes != 1 {
			t.Fatalf("consumer channel %d consume calls = %d", i, consumes)
		}
	}

	// Every consumer channel must be closed exactly once, and the publisher
	// channel must still be closed by Close.
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	for i, ch := range opened {
		if _, _, _, _, closes := ch.snapshot(); closes != 1 {
			t.Fatalf("consumer channel %d closed %d times", i, closes)
		}
	}
	if _, _, _, _, closes := pub.snapshot(); closes != 1 {
		t.Fatalf("publisher channel closed %d times", closes)
	}
}

// A subscription that fails during topology setup must release the channel it
// opened instead of leaking it.
func TestRabbitMQSubscribeReleasesChannelOnDeclareFailure(t *testing.T) {
	pub := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(pub, nil)

	consumer := newFakeRabbitChannel()
	consumer.set(func(f *fakeRabbitChannel) { f.declareErr = errors.New("boom") })
	q.openConsumer = func() (RabbitChannel, error) { return consumer, nil }

	err := q.Subscribe(context.Background(), "audit", "worker", noopHandler)
	if err == nil {
		t.Fatal("declare failure must surface")
	}
	if _, _, _, _, closes := consumer.snapshot(); closes != 1 {
		t.Fatalf("failed consumer channel closed %d times; want 1", closes)
	}
	q.mu.Lock()
	tracked := len(q.consumers)
	q.mu.Unlock()
	if tracked != 0 {
		t.Fatalf("failed consumer channel still tracked: %d", tracked)
	}
	if _, _, _, _, closes := pub.snapshot(); closes != 0 {
		t.Fatal("publisher channel must not be closed by a failed subscribe")
	}
}

// Without an opener (injected channel) consumers fall back to the publisher
// channel, and Close must not close it twice.
func TestRabbitMQInjectedChannelSharedByConsumers(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", noopHandler); err != nil {
		t.Fatal(err)
	}
	if _, _, _, consumes, _ := ch.snapshot(); consumes != 1 {
		t.Fatalf("injected channel consume calls = %d", consumes)
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, closes := ch.snapshot(); closes != 1 {
		t.Fatalf("injected channel closed %d times; want 1", closes)
	}
}

// waitSettlement waits until the channel recorded one ack or nack, then
// returns both so a test can assert which disposition was chosen.
func waitSettlement(t *testing.T, ch *fakeRabbitChannel) ([]uint64, []bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		acks, nackRequeue := ch.settleState()
		if len(acks)+len(nackRequeue) > 0 {
			return acks, nackRequeue
		}
		if time.Now().After(deadline) {
			t.Fatal("delivery was neither acked nor nacked")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// CORE-13 regression: a dead-letter write that the broker rejects leaves no
// durable copy, so the delivery must be requeued rather than acked away.
func TestRabbitMQFailedInvalidEnvelopeDeadLetterRequeues(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	ch.set(func(f *fakeRabbitChannel) {
		f.publishErr = func(string, string, amqp.Publishing) error { return errors.New("dlx unavailable") }
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", noopHandler); err != nil {
		t.Fatal(err)
	}

	ch.deliveries <- amqp.Delivery{DeliveryTag: 7, Body: []byte("{")}
	acks, nackRequeue := waitSettlement(t, ch)
	if len(acks) != 0 {
		t.Fatalf("acks = %v; an unisolated message must not be acknowledged", acks)
	}
	if len(nackRequeue) != 1 || !nackRequeue[0] {
		t.Fatalf("nackRequeue = %v; want one requeue", nackRequeue)
	}
	if attempts := ch.publishAttempts(); len(attempts) != 1 || attempts[0] != rabbitDLX+"|dead" {
		t.Fatalf("publish attempts = %v; want one DLQ attempt", attempts)
	}
}

// CORE-13 regression: the same holds after retry exhaustion — a failed retry
// republish and a failed dead-letter write must not be followed by an ack.
func TestRabbitMQFailedRetryAndDeadLetterRequeues(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	q.SetRetryDelays(0)
	ch.set(func(f *fakeRabbitChannel) {
		f.publishErr = func(string, string, amqp.Publishing) error { return errors.New("broker unavailable") }
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", func(context.Context, Event) error {
		return errors.New("handler failed")
	}); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(Event{ID: "evt_fail", Type: "audit.logged"})
	ch.deliveries <- amqp.Delivery{DeliveryTag: 9, Body: body}
	acks, nackRequeue := waitSettlement(t, ch)
	if len(acks) != 0 {
		t.Fatalf("acks = %v; an unisolated message must not be acknowledged", acks)
	}
	if len(nackRequeue) != 1 || !nackRequeue[0] {
		t.Fatalf("nackRequeue = %v; want one requeue", nackRequeue)
	}
	if attempts := ch.publishAttempts(); len(attempts) != 2 {
		t.Fatalf("publish attempts = %v; want retry queue then DLQ", attempts)
	}
}

// When the retry queue republish fails but the dead-letter copy is accepted,
// the delivery is isolated and can safely be acknowledged.
func TestRabbitMQRetryPublishFallsBackToDeadLetterAndAcks(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	q.SetRetryDelays(0)
	ch.set(func(f *fakeRabbitChannel) {
		f.publishErr = func(exchange, _ string, _ amqp.Publishing) error {
			if exchange == "" {
				return errors.New("retry queue unavailable")
			}
			return nil
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", func(context.Context, Event) error {
		return errors.New("handler failed")
	}); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(Event{ID: "evt_fail", Type: "audit.logged"})
	ch.deliveries <- amqp.Delivery{DeliveryTag: 11, Body: body}
	acks, nackRequeue := waitSettlement(t, ch)
	if len(acks) != 1 || acks[0] != 11 {
		t.Fatalf("acks = %v; an isolated message must be acknowledged", acks)
	}
	if len(nackRequeue) != 0 {
		t.Fatalf("nackRequeue = %v; want no requeue", nackRequeue)
	}
}

// Consumer channels apply basic.qos so flow control bounds in-flight work.
func TestRabbitMQSetsConsumerPrefetch(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	q.SetPrefetchCount(3)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", noopHandler); err != nil {
		t.Fatal(err)
	}
	calls, prefetch := ch.qosState()
	if calls != 1 || prefetch != 3 {
		t.Fatalf("qos calls = %d, prefetch = %d; want 1 call with prefetch 3", calls, prefetch)
	}

	// An unset prefetch still applies a positive default instead of unlimited.
	defaultCh := newFakeRabbitChannel()
	defaultQ := NewRabbitMQQueueWithChannel(defaultCh, nil)
	if err := defaultQ.Subscribe(ctx, "audit", "worker", noopHandler); err != nil {
		t.Fatal(err)
	}
	calls, prefetch = defaultCh.qosState()
	if calls != 1 || prefetch != defaultPrefetch || prefetch <= 0 {
		t.Fatalf("default qos calls = %d, prefetch = %d", calls, prefetch)
	}
}

// A subscription whose channel cannot be configured must fail and release the
// channel instead of consuming without flow control.
func TestRabbitMQSubscribeReleasesChannelOnQosFailure(t *testing.T) {
	q := NewRabbitMQQueueWithChannel(newFakeRabbitChannel(), nil)
	consumer := newFakeRabbitChannel()
	consumer.set(func(f *fakeRabbitChannel) { f.qosErr = errors.New("qos rejected") })
	q.openConsumer = func() (RabbitChannel, error) { return consumer, nil }

	if err := q.Subscribe(context.Background(), "audit", "worker", noopHandler); err == nil {
		t.Fatal("qos failure must surface")
	}
	if _, _, _, _, closes := consumer.snapshot(); closes != 1 {
		t.Fatalf("failed consumer channel closed %d times; want 1", closes)
	}
}

// CORE-13 regression: a broker-side channel close ends the delivery stream.
// The adapter must open a replacement channel and keep consuming the same
// queue instead of silently going dark until the process restarts.
func TestRabbitMQReconnectsAfterConsumerChannelClose(t *testing.T) {
	pub := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(pub, nil)
	q.reconnectDelays = []time.Duration{0}

	var mu sync.Mutex
	var opened []*fakeRabbitChannel
	q.openConsumer = func() (RabbitChannel, error) {
		ch := newFakeRabbitChannel()
		mu.Lock()
		opened = append(opened, ch)
		mu.Unlock()
		return ch, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	handled := make(chan string, 4)
	if err := q.Subscribe(ctx, "audit", "worker", func(_ context.Context, ev Event) error {
		handled <- ev.ID
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	first := firstOpened(t, &mu, &opened)
	body, _ := json.Marshal(Event{ID: "before", Type: "audit.logged"})
	first.deliveries <- amqp.Delivery{DeliveryTag: 1, Body: body}
	select {
	case id := <-handled:
		if id != "before" {
			t.Fatalf("handled = %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first consumer did not handle the message")
	}

	// The connection drops: the broker closes the delivery stream.
	close(first.deliveries)

	second := waitForChannel(t, &mu, &opened, 2)
	body, _ = json.Marshal(Event{ID: "after", Type: "audit.logged"})
	second.deliveries <- amqp.Delivery{DeliveryTag: 2, Body: body}
	select {
	case id := <-handled:
		if id != "after" {
			t.Fatalf("handled after reconnect = %q", id)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reconnected consumer did not resume delivering")
	}

	if _, _, decl, bound, _, _ := second.counts(); decl != "iam:audit:worker" || bound != "iam:audit:worker|audit" {
		t.Fatalf("reconnected declared=%q bound=%q", decl, bound)
	}
	if _, _, _, _, closes := first.snapshot(); closes != 1 {
		t.Fatalf("dead consumer channel closed %d times; want 1", closes)
	}
}

func firstOpened(t *testing.T, mu *sync.Mutex, opened *[]*fakeRabbitChannel) *fakeRabbitChannel {
	t.Helper()
	mu.Lock()
	defer mu.Unlock()
	if len(*opened) == 0 {
		t.Fatal("no consumer channel opened")
	}
	return (*opened)[0]
}

func waitForChannel(t *testing.T, mu *sync.Mutex, opened *[]*fakeRabbitChannel, want int) *fakeRabbitChannel {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		count := len(*opened)
		var ch *fakeRabbitChannel
		if count >= want {
			ch = (*opened)[want-1]
		}
		mu.Unlock()
		if ch != nil {
			return ch
		}
		if time.Now().After(deadline) {
			t.Fatalf("consumer channels opened = %d; want %d", count, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
