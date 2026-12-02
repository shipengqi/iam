package mq_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func testEvent(t *testing.T, typ string) mq.Event {
	t.Helper()
	event, err := mq.NewEvent(mq.EventSpec{Type: typ, TenantID: "t_1"})
	if err != nil {
		t.Fatal(err)
	}
	return event
}

func TestMemoryQueuePubSub(t *testing.T) {
	q := mq.NewMemoryQueue(4)
	defer q.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	got := make([]mq.Event, 0, 2)
	done := make(chan struct{})
	err := q.Subscribe(ctx, "audit", "worker", func(_ context.Context, ev mq.Event) error {
		mu.Lock()
		got = append(got, ev)
		mu.Unlock()
		if len(got) == 2 {
			close(done)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	first := testEvent(t, "audit.logged")
	if err := q.Publish(ctx, "audit", first); err != nil {
		t.Fatal(err)
	}
	if err := q.Publish(ctx, "other", testEvent(t, "ignored")); err != nil {
		t.Fatal(err)
	}
	if err := q.Publish(ctx, "audit", first); err != nil {
		t.Fatal(err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("events were not delivered")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0].ID != first.ID || got[1].ID != first.ID {
		t.Fatalf("events = %+v, want envelope ID %s", got, first.ID)
	}
}

func TestMemoryQueueCloseAndCancel(t *testing.T) {
	q := mq.NewMemoryQueue(4)
	ctx, cancel := context.WithCancel(context.Background())
	var calls int
	var mu sync.Mutex
	if err := q.Subscribe(ctx, "topic", "g", func(context.Context, mq.Event) error {
		mu.Lock()
		calls++
		mu.Unlock()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cancel()
	time.Sleep(20 * time.Millisecond)
	if err := q.Publish(context.Background(), "topic", testEvent(t, "x")); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	seen := calls
	mu.Unlock()
	if seen != 0 {
		t.Fatalf("cancelled subscriber still consumed %d events", seen)
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if err := q.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := q.Publish(context.Background(), "topic", testEvent(t, "closed")); err == nil {
		t.Fatal("publish after close should fail")
	}
	if err := q.Subscribe(context.Background(), "topic", "g", func(context.Context, mq.Event) error { return nil }); err == nil {
		t.Fatal("subscribe after close should fail")
	}
}

func TestMemoryQueueFullBuffer(t *testing.T) {
	q := mq.NewMemoryQueue(1)
	defer q.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{}, 1)
	var once sync.Once
	if err := q.Subscribe(ctx, "topic", "g", func(context.Context, mq.Event) error {
		once.Do(func() { started <- struct{}{} })
		<-ctx.Done() // 阻塞消费者，填满缓冲
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// 第一条被消费者取走并阻塞，第二条填满缓冲，第三条应报错。
	if err := q.Publish(ctx, "topic", testEvent(t, "a")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("consumer did not start")
	}
	if err := q.Publish(ctx, "topic", testEvent(t, "b")); err != nil {
		t.Fatal(err)
	}
	if err := q.Publish(ctx, "topic", testEvent(t, "c")); err == nil {
		t.Fatal("full subscriber buffer should be reported")
	}
}
