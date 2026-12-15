package mq

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

func TestRabbitMQWaitDrainsInFlightHandler(t *testing.T) {
	ch := newFakeRabbitChannel()
	q := NewRabbitMQQueueWithChannel(ch, nil)
	ctx, cancel := context.WithCancel(context.Background())

	started := make(chan struct{})
	release := make(chan struct{})
	if err := q.Subscribe(ctx, "audit", "worker", func(context.Context, Event) error {
		close(started)
		<-release
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(Event{ID: "evt_1", Type: "audit.logged", TenantID: "t_1"})
	if err != nil {
		t.Fatal(err)
	}
	ch.deliveries <- amqp.Delivery{DeliveryTag: 1, Body: body}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}

	cancel()
	waitDone := make(chan struct{})
	go func() {
		q.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
		t.Fatal("Wait returned before the in-flight handler finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case <-waitDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return after the handler finished")
	}
}
