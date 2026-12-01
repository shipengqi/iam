package mq_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
	amqp "github.com/rabbitmq/amqp091-go"
)

type fakeRabbitChannel struct {
	mu              sync.Mutex
	published       []amqp.Publishing
	routingKeys     []string
	deliveries      chan amqp.Delivery
	acks            []uint64
	nacks           []uint64
	declared        string
	bound           string
	exchange        string
	publishExchange string
	declaredFlags   map[string]bool
	confirmed       chan amqp.Confirmation
	returned        chan amqp.Return
	confirmNack     bool
	returnMessage   bool
}

func newFakeRabbitChannel() *fakeRabbitChannel {
	return &fakeRabbitChannel{
		deliveries:    make(chan amqp.Delivery, 4),
		declaredFlags: map[string]bool{},
		confirmed:     make(chan amqp.Confirmation, 32),
		returned:      make(chan amqp.Return, 32),
	}
}

func (f *fakeRabbitChannel) ExchangeDeclare(name, _ string, _, _, _, _ bool, _ amqp.Table) error {
	f.mu.Lock()
	f.exchange = name
	f.mu.Unlock()
	return nil
}
func (f *fakeRabbitChannel) Confirm(bool) error { return nil }
func (f *fakeRabbitChannel) NotifyPublish(confirm chan amqp.Confirmation, _ bool) chan amqp.Confirmation {
	f.confirmed = confirm
	return confirm
}
func (f *fakeRabbitChannel) NotifyReturn(r chan amqp.Return, _ bool) chan amqp.Return {
	f.returned = r
	return r
}
func (f *fakeRabbitChannel) PublishWithContext(_ context.Context, exchange, key string, _, _ bool, msg amqp.Publishing) error {
	f.mu.Lock()
	f.published = append(f.published, msg)
	f.routingKeys = append(f.routingKeys, key)
	f.publishExchange = exchange
	f.mu.Unlock()
	if exchange == "iam.events" && msg.MessageId != "" {
		if f.returnMessage {
			select {
			case f.returned <- amqp.Return{MessageId: msg.MessageId, RoutingKey: key}:
			default:
			}
		} else {
			select {
			case f.confirmed <- amqp.Confirmation{DeliveryTag: 1, Ack: !f.confirmNack}:
			default:
			}
		}
	}
	return nil
}
func (f *fakeRabbitChannel) QueueDeclare(name string, durable, autoDelete, exclusive, _ bool, _ amqp.Table) (amqp.Queue, error) {
	f.mu.Lock()
	f.declared = name
	f.declaredFlags["durable:"+name] = durable
	f.declaredFlags["autoDelete:"+name] = autoDelete
	f.declaredFlags["exclusive:"+name] = exclusive
	f.mu.Unlock()
	return amqp.Queue{Name: name}, nil
}
func (f *fakeRabbitChannel) QueueBind(name, key, _ string, _ bool, _ amqp.Table) error {
	f.mu.Lock()
	f.bound = name + "|" + key
	f.mu.Unlock()
	return nil
}
func (f *fakeRabbitChannel) Consume(_, _ string, _, _, _, _ bool, _ amqp.Table) (<-chan amqp.Delivery, error) {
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
func (f *fakeRabbitChannel) Close() error { return nil }

func (f *fakeRabbitChannel) counts() (int, int, string, string, string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.acks), len(f.nacks), f.declared, f.bound, f.publishExchange, append([]string(nil), f.routingKeys...)
}

func TestRabbitMQPublish(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := mq.NewRabbitMQQueueWithChannel(ch, nil)
	event := mq.Event{ID: "evt_1", Type: "audit.logged", TenantID: "t_1", Payload: json.RawMessage(`{"x":1}`)}
	if err := q.Publish(context.Background(), "audit", event); err != nil {
		t.Fatal(err)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if len(ch.published) != 1 || ch.routingKeys[0] != "audit" || ch.publishExchange != "iam.events" {
		t.Fatalf("published=%d keys=%v exchange=%s", len(ch.published), ch.routingKeys, ch.publishExchange)
	}
	msg := ch.published[0]
	if msg.DeliveryMode != amqp.Persistent || msg.ContentType != "application/json" || msg.MessageId != "evt_1" {
		t.Fatalf("publishing = %+v", msg)
	}
	var decoded mq.Event
	if err := json.Unmarshal(msg.Body, &decoded); err != nil || decoded.Type != "audit.logged" {
		t.Fatalf("body = %s, err = %v", msg.Body, err)
	}
}

func TestRabbitMQPublisherConfirmsAndReturns(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := mq.NewRabbitMQQueueWithChannel(ch, nil)
	if err := q.Publish(context.Background(), "audit", mq.Event{ID: "evt_confirm", TenantID: "t_1"}); err != nil {
		t.Fatalf("confirmed publish: %v", err)
	}
	ch.confirmNack = true
	if err := q.Publish(context.Background(), "audit", mq.Event{ID: "evt_nack", TenantID: "t_1"}); err == nil {
		t.Fatal("broker nack must fail publish")
	}
	ch.confirmNack = false
	ch.returnMessage = true
	// A returned mandatory message is reported before the confirm is consumed.
	ch.mu.Lock()
	ch.returned <- amqp.Return{MessageId: "evt_return", RoutingKey: "audit"}
	ch.mu.Unlock()
	if err := q.Publish(context.Background(), "audit", mq.Event{ID: "evt_return", TenantID: "t_1"}); err == nil {
		t.Fatal("unroutable mandatory message must fail publish")
	}
}

func TestRabbitMQSubscribeRetryAndDLQ(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := mq.NewRabbitMQQueueWithChannel(ch, nil)
	q.SetRetryDelays(time.Hour) // one retry step, no immediate redelivery in the fake
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var handled []string
	var mu sync.Mutex
	err := q.Subscribe(ctx, "audit", "worker", func(_ context.Context, ev mq.Event) error {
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
	goodBody, _ := json.Marshal(mq.Event{ID: "ok", Type: "ok"})
	failBody, _ := json.Marshal(mq.Event{ID: "fail", Type: "fail"})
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
			if key == "iam:audit:retry:1-3600000ms" {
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
	q := mq.NewRabbitMQQueueWithChannel(ch, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, ok := any(q).(mq.HintSubscriber); !ok {
		t.Fatal("rabbit adapter must support per-instance hints")
	}
	if err := q.SubscribeHint(ctx, "policy", "auth-7", func(context.Context, mq.Event) error { return nil }); err != nil {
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
	q := mq.NewRabbitMQQueueWithChannel(newFakeRabbitChannel(), nil)
	if err := q.Subscribe(context.Background(), "", "worker", func(context.Context, mq.Event) error { return nil }); err == nil {
		t.Fatal("empty topic should fail")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
}
