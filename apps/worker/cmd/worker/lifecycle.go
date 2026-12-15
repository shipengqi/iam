package main

import (
	"context"
	"io"
	"log/slog"
	"sync"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// workerRun owns the background goroutines and MQ subscriptions of one
// worker process. Every goroutine the worker starts is tracked so shutdown
// can wait for in-flight work to finish before exporting state or closing
// shared resources.
type workerRun struct {
	ctx    context.Context
	cancel context.CancelFunc
	queue  mq.Queue
	logger *slog.Logger

	wg   sync.WaitGroup
	once sync.Once
}

func newWorkerRun(ctx context.Context, queue mq.Queue, logger *slog.Logger) *workerRun {
	runCtx, cancel := context.WithCancel(ctx)
	return &workerRun{ctx: runCtx, cancel: cancel, queue: queue, logger: logger}
}

// Context is the run context passed to background work and subscriptions.
func (r *workerRun) Context() context.Context { return r.ctx }

// Go starts fn as tracked background work. fn must observe ctx cancellation
// and return so Drain can complete.
func (r *workerRun) Go(name string, fn func(context.Context) error) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if err := fn(r.ctx); err != nil {
			r.logger.Error(name+" stopped", "error", err)
		}
	}()
}

// Drain cancels the run context and blocks until tracked background work and
// every MQ consumer goroutine have returned. It is safe to call more than once.
func (r *workerRun) Drain() {
	r.once.Do(func() {
		r.cancel()
		r.wg.Wait()
		if drainer, ok := r.queue.(mq.Drainer); ok {
			drainer.Wait()
		}
	})
}

// runWorkerLifecycle starts the worker through start, waits for ctx to end,
// and then performs the ordered shutdown:
//
//  1. cancel and wait for relay, purger and MQ consumer goroutines;
//  2. export audit checkpoints while the database is quiet;
//  3. close the queue, then close the database last.
//
// Defers guarantee the same order when start fails partway through.
func runWorkerLifecycle(
	ctx context.Context,
	queue mq.Queue,
	db io.Closer,
	logger *slog.Logger,
	start func(*workerRun) error,
	export func(context.Context) error,
) (retErr error) {
	run := newWorkerRun(ctx, queue, logger)
	defer func() {
		if err := db.Close(); err != nil {
			logger.Error("close database failed", "error", err)
			if retErr == nil {
				retErr = err
			}
		}
	}()
	defer func() {
		if err := queue.Close(); err != nil {
			logger.Error("close queue failed", "error", err)
			if retErr == nil {
				retErr = err
			}
		}
	}()
	defer run.Drain()

	if start != nil {
		if err := start(run); err != nil {
			return err
		}
	}
	<-run.Context().Done()
	run.Drain()
	logger.Info("iam worker stopped")
	if export != nil {
		if err := export(context.Background()); err != nil {
			logger.Error("audit checkpoint export failed", "error", err)
			return err
		}
	}
	return nil
}
