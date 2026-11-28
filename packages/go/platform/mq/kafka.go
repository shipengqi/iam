package mq

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/segmentio/kafka-go"
)

// KafkaWriter 是 *kafka.Writer 的最小接口。
type KafkaWriter interface {
	WriteMessages(ctx context.Context, msgs ...kafka.Message) error
	Close() error
}

// KafkaReader 是 *kafka.Reader 的最小接口。
type KafkaReader interface {
	FetchMessage(ctx context.Context) (kafka.Message, error)
	CommitMessages(ctx context.Context, msgs ...kafka.Message) error
	Close() error
}

// KafkaQueue 用 topic 映射事件主题、group 映射消费者组。
// 消费成功才提交 offset；handler 失败不提交，等待下次拉取重投。
type KafkaQueue struct {
	writer    KafkaWriter
	newReader func(topic, group string) KafkaReader
	seq       atomic.Uint64
	mu        sync.Mutex
	readers   []KafkaReader
	closing   bool
}

// NewKafkaQueue 连接给定 brokers。
func NewKafkaQueue(brokers []string) (*KafkaQueue, error) {
	if len(brokers) == 0 {
		return nil, fmt.Errorf("mq: kafka brokers required")
	}
	addr := kafka.TCP(brokers...)
	writer := &kafka.Writer{
		Addr: addr, Balancer: &kafka.LeastBytes{},
		RequiredAcks: kafka.RequireAll, Async: false,
		AllowAutoTopicCreation: true,
	}
	return NewKafkaQueueWithClients(writer, func(topic, group string) KafkaReader {
		return kafka.NewReader(kafka.ReaderConfig{
			Brokers: brokers, Topic: topic, GroupID: group,
			MinBytes: 1, MaxBytes: 10 << 20,
		})
	}), nil
}

// NewKafkaQueueWithClients 注入 writer/reader 工厂，供测试与自定义配置使用。
func NewKafkaQueueWithClients(writer KafkaWriter, newReader func(topic, group string) KafkaReader) *KafkaQueue {
	return &KafkaQueue{writer: writer, newReader: newReader}
}

func (q *KafkaQueue) Publish(ctx context.Context, topic string, event Event) error {
	if event.ID == "" {
		event.ID = fmt.Sprintf("evt_%d", q.seq.Add(1))
	}
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return q.writer.WriteMessages(ctx, kafka.Message{
		Topic: topic, Key: []byte(event.TenantID), Value: body, Time: event.OccurredAt,
	})
}

func (q *KafkaQueue) Subscribe(ctx context.Context, topic, group string, handler Handler) error {
	if topic == "" || group == "" {
		return fmt.Errorf("mq: kafka topic/group required")
	}
	reader := q.newReader(topic, group)
	q.mu.Lock()
	if q.closing {
		q.mu.Unlock()
		_ = reader.Close()
		return fmt.Errorf("mq: kafka queue closed")
	}
	q.readers = append(q.readers, reader)
	q.mu.Unlock()
	go q.consume(ctx, reader, handler)
	return nil
}

func (q *KafkaQueue) consume(ctx context.Context, reader KafkaReader, handler Handler) {
	for {
		msg, err := reader.FetchMessage(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// 避免 broker 短暂不可用时忙循环。
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		var event Event
		if err := json.Unmarshal(msg.Value, &event); err != nil {
			// 毒消息无法解码，提交 offset 跳过，避免无限重投。
			_ = reader.CommitMessages(ctx, msg)
			continue
		}
		if err := handler(ctx, event); err != nil {
			continue // 不提交，等待重投
		}
		_ = reader.CommitMessages(ctx, msg)
	}
}

func (q *KafkaQueue) Close() error {
	q.mu.Lock()
	if q.closing {
		q.mu.Unlock()
		return nil
	}
	q.closing = true
	readers := q.readers
	q.readers = nil
	q.mu.Unlock()
	var errs []error
	for _, r := range readers {
		if err := r.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := q.writer.Close(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return fmt.Errorf("mq: close kafka: %v", errs)
	}
	return nil
}

var _ Queue = (*KafkaQueue)(nil)
