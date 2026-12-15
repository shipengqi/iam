package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

type eventLog struct {
	mu    sync.Mutex
	order []string
}

func (l *eventLog) add(event string) {
	l.mu.Lock()
	l.order = append(l.order, event)
	l.mu.Unlock()
}

func (l *eventLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.order...)
}

func (l *eventLog) indexOf(t *testing.T, event string) int {
	t.Helper()
	for i, got := range l.snapshot() {
		if got == event {
			return i
		}
	}
	t.Fatalf("event %q missing from %v", event, l.snapshot())
	return -1
}

type recordingCloser struct {
	log  *eventLog
	name string
	err  error
}

func (c *recordingCloser) Close() error {
	c.log.add(c.name)
	return c.err
}

// testQueue simulates an MQ adapter whose consumer has an in-flight handler:
// the handler keeps running after context cancellation until release is closed.
type testQueue struct {
	log     *eventLog
	started chan struct{}
	release chan struct{}
	done    chan struct{}
	wg      sync.WaitGroup
}

func newTestQueue(log *eventLog) *testQueue {
	return &testQueue{
		log: log, started: make(chan struct{}),
		release: make(chan struct{}), done: make(chan struct{}),
	}
}

func (q *testQueue) Publish(context.Context, string, mq.Event) error { return nil }

func (q *testQueue) Subscribe(context.Context, string, string, mq.Handler) error {
	q.wg.Add(1)
	go func() {
		defer q.wg.Done()
		close(q.started)
		<-q.release
		q.log.add("consumer.done")
		close(q.done)
	}()
	return nil
}

func (q *testQueue) Wait() { q.wg.Wait() }

func (q *testQueue) Close() error {
	q.log.add("queue.close")
	return nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// CORE-19 regression: shutdown must cancel and drain the relay, purger and MQ
// consumers before exporting checkpoints, and close the database last.
func TestRunWorkerLifecycleDrainsBeforeExportAndClosesDBLast(t *testing.T) {
	log := &eventLog{}
	queue := newTestQueue(log)
	db := &recordingCloser{log: log, name: "db.close"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	lifecycleDone := make(chan error, 1)
	go func() {
		lifecycleDone <- runWorkerLifecycle(ctx, queue, db, discardLogger(), func(run *workerRun) error {
			run.Go("outbox relay", func(ctx context.Context) error {
				<-ctx.Done()
				log.add("relay.done")
				return nil
			})
			run.Go("gdpr purger", func(ctx context.Context) error {
				<-ctx.Done()
				log.add("purger.done")
				return nil
			})
			return queue.Subscribe(run.Context(), "audit", "iam-worker", nil)
		}, func(context.Context) error {
			log.add("export")
			return nil
		})
	}()

	select {
	case <-queue.started:
	case <-time.After(2 * time.Second):
		t.Fatal("consumer did not start")
	}
	cancel()

	// The consumer handler is still in flight, so export and closes must wait.
	select {
	case err := <-lifecycleDone:
		t.Fatalf("lifecycle returned before draining: %v", err)
	case <-time.After(30 * time.Millisecond):
	}

	close(queue.release)
	select {
	case err := <-lifecycleDone:
		if err != nil {
			t.Fatalf("lifecycle: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lifecycle did not finish after draining")
	}

	exportAt := log.indexOf(t, "export")
	for _, drained := range []string{"relay.done", "purger.done", "consumer.done"} {
		if at := log.indexOf(t, drained); at > exportAt {
			t.Fatalf("%s ran after export: %v", drained, log.snapshot())
		}
	}
	queueCloseAt := log.indexOf(t, "queue.close")
	dbCloseAt := log.indexOf(t, "db.close")
	if exportAt > queueCloseAt || queueCloseAt > dbCloseAt {
		t.Fatalf("shutdown order = %v, want drain -> export -> queue.close -> db.close", log.snapshot())
	}
	if got := log.snapshot()[len(log.snapshot())-1]; got != "db.close" {
		t.Fatalf("database must close last, order = %v", log.snapshot())
	}
}

// A failed subscription must still drain started work and close resources in
// the same order instead of exiting past deferred cleanup.
func TestRunWorkerLifecycleStartFailureDrainsAndClosesInOrder(t *testing.T) {
	log := &eventLog{}
	queue := newTestQueue(log)
	close(queue.release)
	db := &recordingCloser{log: log, name: "db.close"}
	startErr := errors.New("subscribe failed")

	err := runWorkerLifecycle(context.Background(), queue, db, discardLogger(), func(run *workerRun) error {
		run.Go("outbox relay", func(ctx context.Context) error {
			<-ctx.Done()
			log.add("relay.done")
			return nil
		})
		if err := queue.Subscribe(run.Context(), "audit", "iam-worker", nil); err != nil {
			return err
		}
		select {
		case <-queue.started:
		case <-time.After(2 * time.Second):
			return errors.New("consumer did not start")
		}
		return startErr
	}, func(context.Context) error {
		log.add("export")
		return nil
	})
	if !errors.Is(err, startErr) {
		t.Fatalf("error = %v, want %v", err, startErr)
	}
	order := log.snapshot()
	if len(order) == 0 || order[len(order)-1] != "db.close" {
		t.Fatalf("database must close last on setup failure, order = %v", order)
	}
	for _, event := range order {
		if event == "export" {
			t.Fatalf("checkpoint export must not run after a failed start: %v", order)
		}
	}
	if log.indexOf(t, "consumer.done") > log.indexOf(t, "queue.close") ||
		log.indexOf(t, "queue.close") > log.indexOf(t, "db.close") {
		t.Fatalf("shutdown order = %v, want drain -> queue.close -> db.close", order)
	}
}

// workerRun must also drain real MQ adapter consumer goroutines through the
// mq.Drainer interface, not only worker-owned goroutines.
func TestWorkerRunDrainWaitsForMemoryQueueConsumer(t *testing.T) {
	queue := mq.NewMemoryQueue(4)
	defer queue.Close()
	run := newWorkerRun(context.Background(), queue, discardLogger())

	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	if err := queue.Subscribe(run.Context(), "audit", "iam-worker", func(context.Context, mq.Event) error {
		close(started)
		<-release
		close(finished)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	event, err := mq.NewEvent(mq.EventSpec{Type: mq.EventAuditLogged, TenantID: "t_1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Publish(run.Context(), "audit", event); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("consumer handler did not start")
	}

	drained := make(chan struct{})
	go func() {
		run.Drain()
		close(drained)
	}()
	select {
	case <-drained:
		t.Fatal("Drain returned before the in-flight consumer handler finished")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	select {
	case <-drained:
	case <-time.After(2 * time.Second):
		t.Fatal("Drain did not return after the handler finished")
	}
	select {
	case <-finished:
	default:
		t.Fatal("Drain returned before the handler finished")
	}
	run.Drain() // idempotent
}
