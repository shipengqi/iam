package mq

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// MemoryQueue 是进程内 Queue 实现，供本地开发与单进程测试使用。
// 事件只在本进程内可见，不提供跨服务投递；跨进程请实现 RabbitMQ/Kafka/Redis Stream 适配器。
type MemoryQueue struct {
	mu     sync.RWMutex
	subs   map[string][]*memorySubscription
	closed bool
	buffer int
	wg     sync.WaitGroup
}

type memorySubscription struct {
	events chan Event
	done   chan struct{}
	once   sync.Once
}

// NewMemoryQueue 创建内存队列，buffer 为每个订阅的缓冲长度（<=0 时取 64）。
func NewMemoryQueue(buffer int) *MemoryQueue {
	if buffer <= 0 {
		buffer = 64
	}
	return &MemoryQueue{subs: map[string][]*memorySubscription{}, buffer: buffer}
}

// Publish 把事件投递给 topic 的所有订阅者。订阅缓冲满时返回错误，不阻塞业务线程。
func (q *MemoryQueue) Publish(_ context.Context, topic string, event Event) error {
	q.mu.RLock()
	defer q.mu.RUnlock()
	if q.closed {
		return fmt.Errorf("mq: memory queue closed")
	}
	// The envelope owns identity and time. This adapter never generates IDs:
	// a process-local counter would recycle them after a restart (ADR-0011).
	dropped := 0
	prefix := topic + "\x00"
	for key, subs := range q.subs {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		for _, sub := range subs {
			select {
			case sub.events <- event:
			default:
				dropped++
			}
		}
	}
	if dropped > 0 {
		return fmt.Errorf("mq: %d subscriber(s) busy on topic %s", dropped, topic)
	}
	return nil
}

// Subscribe 启动消费者 goroutine；ctx 取消或 Close 调用时退出。
func (q *MemoryQueue) Subscribe(ctx context.Context, topic, group string, handler Handler) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return fmt.Errorf("mq: memory queue closed")
	}
	sub := &memorySubscription{events: make(chan Event, q.buffer), done: make(chan struct{})}
	key := topic + "\x00" + group
	q.subs[key] = append(q.subs[key], sub)
	q.wg.Add(1)
	go func() {
		defer q.wg.Done()
		q.consume(ctx, key, sub, handler)
	}()
	return nil
}

// Wait blocks until every subscription goroutine has exited after its context
// is cancelled or the queue is closed.
func (q *MemoryQueue) Wait() { q.wg.Wait() }

func (q *MemoryQueue) consume(ctx context.Context, key string, sub *memorySubscription, handler Handler) {
	cleanup := func() {
		q.mu.Lock()
		list := q.subs[key]
		for i, s := range list {
			if s == sub {
				q.subs[key] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(q.subs[key]) == 0 {
			delete(q.subs, key)
		}
		q.mu.Unlock()
	}
	for {
		select {
		case <-ctx.Done():
			cleanup()
			return
		case <-sub.done:
			cleanup()
			return
		case ev := <-sub.events:
			_ = handler(ctx, ev)
		}
	}
}

// Close 停止所有消费者。可重复调用。
func (q *MemoryQueue) Close() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return nil
	}
	q.closed = true
	for _, subs := range q.subs {
		for _, sub := range subs {
			sub.once.Do(func() { close(sub.done) })
		}
	}
	q.subs = map[string][]*memorySubscription{}
	return nil
}

var (
	_ Queue   = (*MemoryQueue)(nil)
	_ Drainer = (*MemoryQueue)(nil)
)
