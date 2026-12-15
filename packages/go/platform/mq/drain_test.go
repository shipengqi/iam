package mq_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/segmentio/kafka-go"
)

func TestMemoryQueueWaitDrainsInFlightHandler(t *testing.T) {
	q := mq.NewMemoryQueue(4)
	defer q.Close()
	ctx, cancel := context.WithCancel(context.Background())

	started := make(chan struct{})
	release := make(chan struct{})
	if err := q.Subscribe(ctx, "audit", "worker", func(context.Context, mq.Event) error {
		close(started)
		<-release
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := q.Publish(ctx, "audit", testEvent(t, "audit.logged")); err != nil {
		t.Fatal(err)
	}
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

func TestKafkaQueueWaitDrainsInFlightHandler(t *testing.T) {
	r := &fakeKafkaReader{msgs: make(chan kafka.Message, 1)}
	q := mq.NewKafkaQueueWithClients(&fakeKafkaWriter{}, func(string, string) mq.KafkaReader { return r })
	ctx, cancel := context.WithCancel(context.Background())

	started := make(chan struct{})
	release := make(chan struct{})
	if err := q.Subscribe(ctx, "audit", "worker", func(context.Context, mq.Event) error {
		close(started)
		<-release
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(mq.Event{ID: "evt_1", Type: "audit.logged", TenantID: "t_1"})
	if err != nil {
		t.Fatal(err)
	}
	r.msgs <- kafka.Message{Key: []byte("evt_1"), Value: body}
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
