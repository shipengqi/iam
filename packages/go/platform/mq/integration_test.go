package mq_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// 设置 RABBITMQ_URL 时执行真实 broker 连通测试，默认跳过。
func TestRabbitMQIntegration(t *testing.T) {
	url := os.Getenv("RABBITMQ_URL")
	if url == "" {
		t.Skip("RABBITMQ_URL not set")
	}
	q, err := mq.NewRabbitMQQueue(url)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got := make(chan mq.Event, 1)
	if err := q.Subscribe(ctx, "iam.integration", "test", func(_ context.Context, ev mq.Event) error {
		got <- ev
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	event, err := mq.NewEvent(mq.EventSpec{Type: "integration.check", TenantID: "t_1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Publish(ctx, "iam.integration", event); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-got:
		if ev.Type != "integration.check" || ev.ID == "" {
			t.Fatalf("event = %+v", ev)
		}
	case <-ctx.Done():
		t.Fatal("event not delivered by broker")
	}
}

// 设置 KAFKA_BROKERS 时执行真实 broker 连通测试，默认跳过。
func TestKafkaIntegration(t *testing.T) {
	brokers := os.Getenv("KAFKA_BROKERS")
	if brokers == "" {
		t.Skip("KAFKA_BROKERS not set")
	}
	q, err := mq.NewKafkaQueue([]string{brokers})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	got := make(chan mq.Event, 1)
	if err := q.Subscribe(ctx, "iam.integration", "test", func(_ context.Context, ev mq.Event) error {
		got <- ev
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	event, err := mq.NewEvent(mq.EventSpec{Type: "integration.check", TenantID: "t_1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Publish(ctx, "iam.integration", event); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-got:
		if ev.Type != "integration.check" || ev.ID == "" {
			t.Fatalf("event = %+v", ev)
		}
	case <-ctx.Done():
		t.Fatal("event not delivered by broker")
	}
}
