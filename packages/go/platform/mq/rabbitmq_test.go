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
	acks            []uint64
	nacks           []uint64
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

func (f *fakeRabbitChannel) Ack(tag uint64, _ bool) error {
	f.mu.Lock()
	f.acks = append(f.acks, tag)
	f.mu.Unlock()
	return nil
}

func (f *fakeRabbitChannel) Nack(tag uint64, _, _ bool) error {
	f.mu.Lock()
	f.nacks = append(f.nacks, tag)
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
