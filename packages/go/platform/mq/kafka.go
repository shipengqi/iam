package mq

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/retrypolicy"
	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/plain"
	"github.com/segmentio/kafka-go/sasl/scram"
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

// dlqRetryBase and dlqRetryMax bound the wait between dead-letter write
// attempts. They stay short enough that a transient writer outage only pauses
// the partition, and long enough not to spin while the broker is down.
const (
	dlqRetryBase = 100 * time.Millisecond
	dlqRetryMax  = 30 * time.Second
)

// KafkaQueue maps event topics to Kafka topics and group to consumer group.
// A failed message blocks its partition until it succeeds or is isolated in
// the DLQ topic; no later offset can be committed past it.
type KafkaQueue struct {
	writer    KafkaWriter
	newReader func(topic, group string) KafkaReader
	mu        sync.Mutex
	readers   []KafkaReader
	closing   bool
	retry     []time.Duration
	wg        sync.WaitGroup

	// dlqBase/dlqMax bound the backoff used while retrying a failed
	// dead-letter write.
	dlqBase time.Duration
	dlqMax  time.Duration
}

func NewKafkaQueue(brokers []string) (*KafkaQueue, error) {
	if len(brokers) == 0 {
		return nil, fmt.Errorf("mq: kafka brokers required")
	}
	dialer, err := kafkaDialerFromEnv()
	if err != nil {
		return nil, err
	}
	// WriterConfig 是把 Dialer（含 TLS/SASL）传给 Writer 的受支持入口；
	// 直接构造 Writer 会忽略 Dialer 而使用默认明文连接。
	writer := kafka.NewWriter(kafka.WriterConfig{
		Brokers: brokers, Dialer: dialer, Balancer: &kafka.LeastBytes{},
		RequiredAcks: int(kafka.RequireAll), Async: false,
	})
	writer.AllowAutoTopicCreation = true
	return NewKafkaQueueWithClients(writer, func(topic, group string) KafkaReader {
		return kafka.NewReader(kafka.ReaderConfig{
			Brokers: brokers, Topic: topic, GroupID: group,
			Dialer: dialer, MinBytes: 1, MaxBytes: 10 << 20,
		})
	}), nil
}

// kafkaDialerFromEnv 把部署配置真正传给 Kafka 连接：TLS 与 SASL 的参数由代码读取，
// 不再只在配置样例里出现。未知 mechanism 或缺凭据在启动期失败，不静默降级为明文。
func kafkaDialerFromEnv() (*kafka.Dialer, error) {
	dialer := &kafka.Dialer{}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("KAFKA_TLS")), "true") {
		dialer.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	mechanism := strings.ToLower(strings.TrimSpace(os.Getenv("KAFKA_SASL_MECHANISM")))
	if mechanism == "" {
		return dialer, nil
	}
	username, password := os.Getenv("KAFKA_USERNAME"), os.Getenv("KAFKA_PASSWORD")
	if username == "" || password == "" {
		return nil, fmt.Errorf("mq: KAFKA_USERNAME and KAFKA_PASSWORD are required for SASL")
	}
	switch mechanism {
	case "plain":
		dialer.SASLMechanism = plain.Mechanism{Username: username, Password: password}
	case "scram-sha-256", "scram-sha-512":
		algo := scram.SHA256
		if mechanism == "scram-sha-512" {
			algo = scram.SHA512
		}
		saslMechanism, err := scram.Mechanism(algo, username, password)
		if err != nil {
			return nil, fmt.Errorf("mq: configure kafka SASL: %w", err)
		}
		dialer.SASLMechanism = saslMechanism
	default:
		return nil, fmt.Errorf("mq: unsupported KAFKA_SASL_MECHANISM %q", mechanism)
	}
	return dialer, nil
}

func NewKafkaQueueWithClients(writer KafkaWriter, newReader func(topic, group string) KafkaReader) *KafkaQueue {
	return &KafkaQueue{
		writer: writer, newReader: newReader,
		retry:   append([]time.Duration(nil), DefaultRetryDelays...),
		dlqBase: dlqRetryBase, dlqMax: dlqRetryMax,
	}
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
	// Identity and time belong to the envelope produced by NewEvent; the
	// transport only maps them onto Kafka fields.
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
	q.wg.Add(1)
	q.mu.Unlock()
	go func() {
		defer q.wg.Done()
		q.consume(ctx, reader, topic, handler)
	}()
	return nil
}

// Wait blocks until every consumer goroutine has exited after its context is
// cancelled.
func (q *KafkaQueue) Wait() { q.wg.Wait() }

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
			// The dead-letter copy must exist before the offset moves: a later
			// commit also commits this message, so a dropped DLQ write would
			// lose it permanently.
			if err := q.deadLetterWithRetry(ctx, topic, msg, "invalid envelope", err.Error()); err != nil {
				return // cancelled; the offset stays uncommitted
			}
			_ = reader.CommitMessages(ctx, msg)
			continue
		}
		if err := q.handleWithRetry(ctx, topic, msg, event, handler); err != nil {
			// Nothing was isolated, so the offset must not advance. Only a
			// cancelled context gets here; the partition resumes on restart.
			return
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
			return q.deadLetterWithRetry(ctx, topic, msg, "handler failed", err.Error())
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

// deadLetterWithRetry writes msg to the DLQ, retrying with bounded backoff
// until the copy is accepted or the caller cancels. Kafka group offsets are
// cumulative within a partition, so a message that was neither handled nor
// isolated must keep blocking FetchMessage instead of being skipped.
func (q *KafkaQueue) deadLetterWithRetry(ctx context.Context, topic string, msg kafka.Message, reason, detail string) error {
	q.mu.Lock()
	base, max := q.dlqBase, q.dlqMax
	q.mu.Unlock()
	if base <= 0 {
		base = dlqRetryBase
	}
	for attempt := 1; ; attempt++ {
		if err := q.toDeadLetter(ctx, topic, msg, reason, detail); err == nil {
			return nil
		}
		if !sleepCtx(ctx, retrypolicy.Backoff(base, attempt, max)) {
			return ctx.Err()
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

var (
	_ Queue   = (*KafkaQueue)(nil)
	_ Drainer = (*KafkaQueue)(nil)
)
