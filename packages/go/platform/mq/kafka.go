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

// KafkaWriter is the minimal *kafka.Writer interface.
type KafkaWriter interface {
	WriteMessages(ctx context.Context, msgs ...kafka.Message) error
	Close() error
}

// KafkaReader is the minimal *kafka.Reader interface.
type KafkaReader interface {
	FetchMessage(ctx context.Context) (kafka.Message, error)
	CommitMessages(ctx context.Context, msgs ...kafka.Message) error
	Close() error
}

// KafkaQueue maps event topics to Kafka topics and group to consumer group.
// A failed message blocks its partition until it succeeds or is isolated in
// the DLQ topic; no later offset can be committed past it.
type KafkaQueue struct {
	writer    KafkaWriter
	newReader func(topic, group string) KafkaReader
	seq       atomic.Uint64
	mu        sync.Mutex
	readers   []KafkaReader
	closing   bool
	retry     []time.Duration
}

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

func NewKafkaQueueWithClients(writer KafkaWriter, newReader func(topic, group string) KafkaReader) *KafkaQueue {
	return &KafkaQueue{writer: writer, newReader: newReader, retry: append([]time.Duration(nil), DefaultRetryDelays...)}
}

func (q *KafkaQueue) SetRetryDelays(delays ...time.Duration) {
	if len(delays) == 0 {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.retry = append([]time.Duration(nil), delays...)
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
	go q.consume(ctx, reader, topic, handler)
	return nil
}

func (q *KafkaQueue) consume(ctx context.Context, reader KafkaReader, topic string, handler Handler) {
	for {
		msg, err := reader.FetchMessage(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		var event Event
		if err := json.Unmarshal(msg.Value, &event); err != nil {
			_ = q.toDeadLetter(ctx, topic, msg, "invalid envelope", err.Error())
			_ = reader.CommitMessages(ctx, msg)
			continue
		}
		if err := q.handleWithRetry(ctx, topic, msg, event, handler); err != nil {
			if ctx.Err() != nil {
				return
			}
			continue // context cancelled before disposition; leave offset uncommitted
		}
		// Only this message is committed, and only after it is handled or isolated.
		_ = reader.CommitMessages(ctx, msg)
	}
}

func (q *KafkaQueue) handleWithRetry(ctx context.Context, topic string, msg kafka.Message, event Event, handler Handler) error {
	q.mu.Lock()
	delays := append([]time.Duration(nil), q.retry...)
	q.mu.Unlock()
	for attempt := 0; ; attempt++ {
		err := handler(ctx, event)
		if err == nil {
			return nil
		}
		if attempt >= len(delays) {
			return q.toDeadLetter(ctx, topic, msg, "handler failed", err.Error())
		}
		delay := delays[attempt]
		if delay <= 0 {
			delay = time.Millisecond
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

func (q *KafkaQueue) toDeadLetter(ctx context.Context, topic string, msg kafka.Message, reason, detail string) error {
	headers := append([]kafka.Header(nil), msg.Headers...)
	headers = append(headers,
		kafka.Header{Key: "x-failure-reason", Value: []byte(reason)},
		kafka.Header{Key: "x-failure-detail", Value: []byte(detail)},
	)
	return q.writer.WriteMessages(ctx, kafka.Message{
		Topic: topic + ".dlq", Key: msg.Key, Value: msg.Value, Headers: headers,
		Time: msg.Time,
	})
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
