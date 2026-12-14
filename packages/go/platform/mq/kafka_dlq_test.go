package mq

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/segmentio/kafka-go"
)

// flakyKafkaWriter fails a configurable number of writes before accepting any.
type flakyKafkaWriter struct {
	mu       sync.Mutex
	failures int
	attempts int
	written  []kafka.Message
}

func (w *flakyKafkaWriter) WriteMessages(_ context.Context, msgs ...kafka.Message) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.attempts += len(msgs)
	if w.failures > 0 {
		w.failures--
		return errors.New("dlq topic unavailable")
	}
	w.written = append(w.written, msgs...)
	return nil
}

func (w *flakyKafkaWriter) Close() error { return nil }

func (w *flakyKafkaWriter) state() (attempts int, written []kafka.Message) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.attempts, append([]kafka.Message(nil), w.written...)
}

// recordingKafkaReader replays queued messages and records commits.
type recordingKafkaReader struct {
	msgs chan kafka.Message
	mu   sync.Mutex
	done []string
}

func (r *recordingKafkaReader) FetchMessage(ctx context.Context) (kafka.Message, error) {
	select {
	case <-ctx.Done():
		return kafka.Message{}, ctx.Err()
	case msg := <-r.msgs:
		return msg, nil
	}
}

func (r *recordingKafkaReader) CommitMessages(_ context.Context, msgs ...kafka.Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, msg := range msgs {
		r.done = append(r.done, string(msg.Key))
	}
	return nil
}

func (r *recordingKafkaReader) Close() error { return nil }

func (r *recordingKafkaReader) committed() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.done...)
}

func newDLQTestQueue(t *testing.T, writer KafkaWriter, reader KafkaReader) *KafkaQueue {
	t.Helper()
	q := NewKafkaQueueWithClients(writer, func(string, string) KafkaReader { return reader })
	q.SetRetryDelays(time.Millisecond)
	q.dlqBase = time.Millisecond
	q.dlqMax = 2 * time.Millisecond
	return q
}

// CORE-13 regression: a failed dead-letter write must not be followed by a
// commit. Committing the next message would advance past the unisolated one
// and lose it for the group.
func TestKafkaRetriesDeadLetterBeforeCommitting(t *testing.T) {
	reader := &recordingKafkaReader{msgs: make(chan kafka.Message, 2)}
	writer := &flakyKafkaWriter{failures: 2}
	q := newDLQTestQueue(t, writer, reader)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", func(context.Context, Event) error { return nil }); err != nil {
		t.Fatal(err)
	}

	reader.msgs <- kafka.Message{Key: []byte("poison"), Value: []byte("{")}
	commits := waitCommits(t, reader, 1)
	if len(commits) != 1 || commits[0] != "poison" {
		t.Fatalf("commits = %v", commits)
	}
	attempts, written := writer.state()
	if attempts != 3 {
		t.Fatalf("dlq attempts = %d; want 3 (two failures then success)", attempts)
	}
	if len(written) != 1 || written[0].Topic != "audit.dlq" {
		t.Fatalf("dead letters = %+v", written)
	}
}

// CORE-13 regression: while the dead-letter write keeps failing the partition
// stays blocked — no offset is committed and no later message is fetched.
func TestKafkaNeverCommitsWhileDeadLetterFails(t *testing.T) {
	reader := &recordingKafkaReader{msgs: make(chan kafka.Message, 2)}
	writer := &flakyKafkaWriter{failures: 1 << 20}
	q := newDLQTestQueue(t, writer, reader)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", func(context.Context, Event) error { return nil }); err != nil {
		t.Fatal(err)
	}

	reader.msgs <- kafka.Message{Key: []byte("poison"), Value: []byte("{")}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if attempts, _ := writer.state(); attempts >= 3 {
			break
		}
		if time.Now().After(deadline) {
			attempts, _ := writer.state()
			t.Fatalf("dlq attempts = %d; want repeated retries", attempts)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if commits := reader.committed(); len(commits) != 0 {
		t.Fatalf("commits = %v; an unisolated message must not advance the offset", commits)
	}

	cancel()
	time.Sleep(20 * time.Millisecond)
	if commits := reader.committed(); len(commits) != 0 {
		t.Fatalf("commits after shutdown = %v", commits)
	}
}

// A handler whose retries are exhausted is isolated through the same retrying
// dead-letter path, and the offset advances only after that copy is accepted.
func TestKafkaHandlerExhaustionDeadLettersBeforeCommit(t *testing.T) {
	reader := &recordingKafkaReader{msgs: make(chan kafka.Message, 2)}
	writer := &flakyKafkaWriter{failures: 1}
	q := newDLQTestQueue(t, writer, reader)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Subscribe(ctx, "audit", "worker", func(context.Context, Event) error {
		return errors.New("handler failed")
	}); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(Event{ID: "evt_fail", Type: "audit.logged"})
	reader.msgs <- kafka.Message{Key: []byte("fail"), Value: body}
	commits := waitCommits(t, reader, 1)
	if len(commits) != 1 || commits[0] != "fail" {
		t.Fatalf("commits = %v", commits)
	}
	if attempts, written := writer.state(); attempts != 2 || len(written) != 1 {
		t.Fatalf("dlq attempts = %d, written = %d; want 2 attempts and one dead letter", attempts, len(written))
	}
}

func waitCommits(t *testing.T, reader *recordingKafkaReader, want int) []string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		commits := reader.committed()
		if len(commits) >= want {
			return commits
		}
		if time.Now().After(deadline) {
			t.Fatalf("commits = %v; want %d", commits, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
