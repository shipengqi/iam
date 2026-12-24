package mq

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

type fakeRabbitConn struct {
	mu       sync.Mutex
	closed   bool
	channels []*fakeRabbitChannel
}

func (c *fakeRabbitConn) Channel() (RabbitChannel, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, amqp.ErrClosed
	}
	ch := newFakeRabbitChannel()
	c.channels = append(c.channels, ch)
	return ch, nil
}

func (c *fakeRabbitConn) IsClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *fakeRabbitConn) Close() error {
	c.mu.Lock()
	already := c.closed
	c.closed = true
	channels := append([]*fakeRabbitChannel(nil), c.channels...)
	c.mu.Unlock()
	if already {
		return nil
	}
	for _, ch := range channels {
		ch.mu.Lock()
		ch.publishErr = func(string, string, amqp.Publishing) error { return amqp.ErrClosed }
		if ch.deliveries != nil && ch.consumeCalls > 0 {
			close(ch.deliveries)
		}
		ch.mu.Unlock()
		_ = ch.Close()
	}
	return nil
}

// 回归：底层 AMQP 连接断开（broker 重启/TCP 断连）后，RabbitMQQueue 必须通过 dial
// 重建连接、发布通道与消费通道，不能在已关闭旧连接上永远返回 ErrClosed。
func TestRabbitMQRedialsOnConnectionDropForConsumerAndPublish(t *testing.T) {
	conn1 := &fakeRabbitConn{}
	conn2 := &fakeRabbitConn{}
	var dials atomic.Int32

	ch1, err := conn1.Channel()
	if err != nil {
		t.Fatal(err)
	}
	q := NewRabbitMQQueueWithChannel(ch1, conn1)
	q.activeConn = conn1
	q.dial = func() (rabbitConn, error) {
		if dials.Add(1) == 1 {
			return conn2, nil
		}
		return &fakeRabbitConn{}, nil
	}
	q.openConsumer = q.openConsumerWithRedial
	q.reconnectDelays = []time.Duration{time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	got := make(chan string, 2)
	if err := q.Subscribe(ctx, "audit", "worker", func(_ context.Context, ev Event) error {
		got <- ev.ID
		return nil
	}); err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	// 模拟 broker 重启导致 conn1 断开（所有旧 channel 关闭）
	_ = conn1.Close()

	// 等待 supervisor redial 到 conn2 并打开新的消费者 channel（Consume 被调用过）
	deadline := time.Now().Add(2 * time.Second)
	var recovered *fakeRabbitChannel
	for time.Now().Before(deadline) {
		conn2.mu.Lock()
		for _, ch := range conn2.channels {
			ch.mu.Lock()
			hasConsumer := ch.consumeCalls > 0
			ch.mu.Unlock()
			if hasConsumer {
				recovered = ch
			}
		}
		conn2.mu.Unlock()
		if recovered != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if recovered == nil {
		t.Fatalf("consumer did not redial onto conn2 (dials=%d)", dials.Load())
	}

	// 验证新连接上的消费者恢复收消息
	recovered.deliveries <- amqp.Delivery{
		Body: []byte(`{"id":"evt_after_restart","type":"audit.logged","tenant_id":"t1"}`),
	}
	select {
	case id := <-got:
		if id != "evt_after_restart" {
			t.Fatalf("got event id = %q, want evt_after_restart", id)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event on redialed consumer")
	}

	// 验证 Publish 在新连接上也正常工作（且若 conn2 再断开也能自动 redial）
	_ = conn2.Close()
	if err := q.Publish(ctx, "audit", Event{ID: "evt_pub", Type: EventAuditLogged, TenantID: "t1"}); err != nil {
		t.Fatalf("publish after connection drop failed: %v", err)
	}
	if dials.Load() < 2 {
		t.Fatalf("expected second redial on Publish after conn2 close, dials=%d", dials.Load())
	}

	cancel()
	_ = q.Close()
	q.Wait()
}
