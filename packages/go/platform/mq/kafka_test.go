package mq_test

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/segmentio/kafka-go"
)

type fakeKafkaWriter struct {
	mu   sync.Mutex
	msgs []kafka.Message
}

func (w *fakeKafkaWriter) WriteMessages(_ context.Context, msgs ...kafka.Message) error {
	w.mu.Lock()
	w.msgs = append(w.msgs, msgs...)
	w.mu.Unlock()
	return nil
}
func (w *fakeKafkaWriter) Close() error { return nil }
func (w *fakeKafkaWriter) topics() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	topics := make([]string, 0, len(w.msgs))
	for _, msg := range w.msgs {
		topics = append(topics, msg.Topic)
	}
	return topics
}

type fakeKafkaReader struct {
	msgs      chan kafka.Message
	mu        sync.Mutex
	committed []string
}

func (r *fakeKafkaReader) FetchMessage(ctx context.Context) (kafka.Message, error) {
	select {
	case <-ctx.Done():
		return kafka.Message{}, ctx.Err()
	case msg := <-r.msgs:
		return msg, nil
	}
}
func (r *fakeKafkaReader) CommitMessages(_ context.Context, msgs ...kafka.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, msg := range msgs {
		r.committed = append(r.committed, string(msg.Key))
	}
	return nil
}
func (r *fakeKafkaReader) Close() error { return nil }
func (r *fakeKafkaReader) commits() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.committed...)
}

func TestKafkaPublish(t *testing.T) {
	w := &fakeKafkaWriter{}
	q := mq.NewKafkaQueueWithClients(w, nil)
	event := mq.Event{ID: "evt_1", Type: "audit.logged", TenantID: "t_1", Payload: json.RawMessage(`{"x":1}`)}
	if err := q.Publish(context.Background(), "audit", event); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.msgs) != 1 || w.msgs[0].Topic != "audit" || string(w.msgs[0].Key) != "t_1" {
		t.Fatalf("messages = %+v", w.msgs)
	}
	var decoded mq.Event
	if err := json.Unmarshal(w.msgs[0].Value, &decoded); err != nil || decoded.ID != "evt_1" {
		t.Fatalf("value = %s, err = %v", w.msgs[0].Value, err)
	}
}

func TestKafkaSubscribeDoesNotSkipFailedMessage(t *testing.T) {
	r := &fakeKafkaReader{msgs: make(chan kafka.Message, 3)}
	w := &fakeKafkaWriter{}
	q := mq.NewKafkaQueueWithClients(w, func(topic, group string) mq.KafkaReader {
		if topic != "audit" || group != "worker" {
			t.Fatalf("topic/group = %s/%s", topic, group)
		}
		return r
	})
	q.SetRetryDelays(time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	failedOnce := false
	if err := q.Subscribe(ctx, "audit", "worker", func(_ context.Context, ev mq.Event) error {
		if ev.Type == "fail" {
			mu.Lock()
			defer mu.Unlock()
			if !failedOnce {
				failedOnce = true
				return context.Canceled
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	bodyOK, _ := json.Marshal(mq.Event{ID: "ok", Type: "ok"})
	bodyFail, _ := json.Marshal(mq.Event{ID: "fail", Type: "fail"})
	r.msgs <- kafka.Message{Key: []byte("ok"), Value: bodyOK}
	r.msgs <- kafka.Message{Key: []byte("fail"), Value: bodyFail}
	r.msgs <- kafka.Message{Key: []byte("poison"), Value: []byte("{")}

	deadline := time.Now().Add(2 * time.Second)
	for {
		commits := r.commits()
		if len(commits) == 3 {
			if commits[0] != "ok" || commits[1] != "fail" || commits[2] != "poison" {
				t.Fatalf("commits = %v", commits)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("commits = %v", commits)
		}
		time.Sleep(10 * time.Millisecond)
	}
	topics := w.topics()
	if len(topics) != 1 || topics[0] != "audit.dlq" {
		t.Fatalf("dlq topics = %v", topics)
	}
}

func TestKafkaValidationAndClose(t *testing.T) {
	if _, err := mq.NewKafkaQueue(nil); err == nil {
		t.Fatal("empty brokers should fail")
	}
	q := mq.NewKafkaQueueWithClients(&fakeKafkaWriter{}, nil)
	if err := q.Subscribe(context.Background(), "", "g", func(context.Context, mq.Event) error { return nil }); err == nil {
		t.Fatal("empty topic should fail")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
}
