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
	mu          sync.Mutex
	published   []amqp.Publishing
	routingKeys []string
	deliveries  chan amqp.Delivery
	acks        []uint64
	nacks       []uint64
	declared    string
	bound       string
	exchange    string
}

func newFakeRabbitChannel() *fakeRabbitChannel {
	return &fakeRabbitChannel{deliveries: make(chan amqp.Delivery, 4)}
}

func (f *fakeRabbitChannel) ExchangeDeclare(name, _ string, _, _, _, _ bool, _ amqp.Table) error {
	f.mu.Lock()
	f.exchange = name
	f.mu.Unlock()
	return nil
}
func (f *fakeRabbitChannel) PublishWithContext(_ context.Context, exchange, key string, _, _ bool, msg amqp.Publishing) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.published = append(f.published, msg)
	f.routingKeys = append(f.routingKeys, key)
	f.exchange = exchange
	return nil
}
func (f *fakeRabbitChannel) QueueDeclare(name string, _, _, _, _ bool, _ amqp.Table) (amqp.Queue, error) {
	f.mu.Lock()
	f.declared = name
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

func (f *fakeRabbitChannel) counts() (int, int, string, string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.acks), len(f.nacks), f.declared, f.bound, f.exchange
}

func TestRabbitMQPublish(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := mq.NewRabbitMQQueueWithChannel(ch, nil)
	event := mq.Event{Type: "audit.logged", TenantID: "t_1", Payload: json.RawMessage(`{"x":1}`)}
	if err := q.Publish(context.Background(), "audit", event); err != nil {
		t.Fatal(err)
	}
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if len(ch.published) != 1 || ch.routingKeys[0] != "audit" || ch.exchange != "iam.events" {
		t.Fatalf("published=%d keys=%v exchange=%s", len(ch.published), ch.routingKeys, ch.exchange)
	}
	msg := ch.published[0]
	if msg.DeliveryMode != amqp.Persistent || msg.ContentType != "application/json" || msg.MessageId == "" {
		t.Fatalf("publishing = %+v", msg)
	}
	var decoded mq.Event
	if err := json.Unmarshal(msg.Body, &decoded); err != nil || decoded.Type != "audit.logged" {
		t.Fatalf("body = %s, err = %v", msg.Body, err)
	}
}

func TestRabbitMQSubscribeAckNack(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := mq.NewRabbitMQQueueWithChannel(ch, nil)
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
	bad := mq.Event{ID: "ok", Type: "ok"}
	goodBody, _ := json.Marshal(bad)
	failBody, _ := json.Marshal(mq.Event{ID: "fail", Type: "fail"})
	ch.deliveries <- amqp.Delivery{DeliveryTag: 1, Body: goodBody}
	ch.deliveries <- amqp.Delivery{DeliveryTag: 2, Body: failBody}
	ch.deliveries <- amqp.Delivery{DeliveryTag: 3, Body: []byte("{")}

	deadline := time.Now().Add(2 * time.Second)
	for {
		acks, nacks, declared, bound, exchange := ch.counts()
		if declared != "iam:audit:worker" || bound != "iam:audit:worker|audit" || exchange != "iam.events" {
			t.Fatalf("declared=%q bound=%q exchange=%q", declared, bound, exchange)
		}
		if acks == 1 && nacks == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("acks=%d nacks=%d", acks, nacks)
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(handled) != 2 || handled[0] != "ok" || handled[1] != "fail" {
		t.Fatalf("handled = %v", handled)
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
