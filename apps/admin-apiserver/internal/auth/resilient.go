package auth

import (
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	breakerClosed = iota
	breakerOpen
	breakerHalfOpen
)

// ResilienceConfig controls the retry/circuit state machine. It is loaded by
// the process configuration module; this package never reads the environment.
type ResilienceConfig struct {
	MaxAttempts      int
	Backoff          time.Duration
	FailureThreshold int
	Cooldown         time.Duration
}

func DefaultResilienceConfig() ResilienceConfig {
	return ResilienceConfig{MaxAttempts: 2, Backoff: 50 * time.Millisecond, FailureThreshold: 5, Cooldown: 5 * time.Second}
}

// ResilientInterceptor is a unary gRPC interceptor. Every RPC on the client
// connection gets the same policy without a hand-written wrapper per method;
// adding an RPC to the proto no longer changes this module.
type ResilientInterceptor struct {
	cfg      ResilienceConfig
	mu       sync.Mutex
	state    int
	failures int
	openedAt time.Time

	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

type InterceptorOption func(*ResilientInterceptor)

// WithInterceptorClock injects a deterministic clock for state-machine tests.
func WithInterceptorClock(now func() time.Time) InterceptorOption {
	return func(i *ResilientInterceptor) { i.now = now }
}

// WithInterceptorSleep injects a deterministic sleeper for tests.
func WithInterceptorSleep(sleep func(context.Context, time.Duration) error) InterceptorOption {
	return func(i *ResilientInterceptor) { i.sleep = sleep }
}

// NewResilientInterceptor builds the shared policy. It returns the interceptor
// function directly so dialing code installs one option and uses the plain
// generated client.
func NewResilientInterceptor(cfg ResilienceConfig, opts ...InterceptorOption) grpc.UnaryClientInterceptor {
	if cfg.MaxAttempts < 1 {
		cfg.MaxAttempts = 1
	}
	if cfg.FailureThreshold < 1 {
		cfg.FailureThreshold = 1
	}
	i := &ResilientInterceptor{cfg: cfg}
	i.now = time.Now
	i.sleep = func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	for _, opt := range opts {
		opt(i)
	}
	return i.intercept
}

func (i *ResilientInterceptor) currentTime() time.Time {
	if i.now == nil {
		return time.Now()
	}
	return i.now()
}

// before decides whether the RPC may proceed. probing reports that this call
// is the single half-open probe: the caller must settle the breaker exactly
// once, whatever the outcome, or the state machine deadlocks in half-open.
func (i *ResilientInterceptor) before() (probing bool, err error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	now := i.currentTime()
	switch i.state {
	case breakerOpen:
		if now.Before(i.openedAt.Add(i.cfg.Cooldown)) {
			return false, status.Error(codes.Unavailable, "auth-service circuit breaker open")
		}
		i.state = breakerHalfOpen
		return true, nil
	case breakerHalfOpen:
		return false, status.Error(codes.Unavailable, "auth-service circuit breaker probing")
	default:
		return false, nil
	}
}

func (i *ResilientInterceptor) onSuccess() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.state = breakerClosed
	i.failures = 0
}

func (i *ResilientInterceptor) onFailure() {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.state == breakerHalfOpen {
		i.state = breakerOpen
		i.openedAt = i.currentTime()
		return
	}
	i.failures++
	if i.failures >= i.cfg.FailureThreshold {
		i.state = breakerOpen
		i.openedAt = i.currentTime()
	}
}

func retryable(err error) bool {
	if err == nil {
		return false
	}
	code := status.Code(err)
	return code == codes.Unavailable || code == codes.ResourceExhausted
}

// breakerFailure reports whether an error is evidence that auth-service is
// unavailable. DeadlineExceeded counts: a probe that times out proves the
// dependency is not healthy and must reopen the breaker.
func breakerFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.ResourceExhausted, codes.DeadlineExceeded:
		return true
	}
	return false
}

// probeFailure reports whether an inconclusive probe should reopen the breaker.
// A canceled probe carries no health signal, but leaving the breaker half-open
// would reject every later RPC forever, so fail closed back to open.
func probeFailure(err error) bool {
	if breakerFailure(err) {
		return true
	}
	return errors.Is(err, context.Canceled) || status.Code(err) == codes.Canceled
}

// settleProbe closes or reopens the breaker once the probe finishes. An
// application-level gRPC error (e.g. InvalidArgument, NotFound, Internal)
// proves auth-service answered, so it closes the breaker; transport, timeout
// and cancellation errors reopen it.
func (i *ResilientInterceptor) settleProbe(err error) {
	if probeFailure(err) {
		i.onFailure()
		return
	}
	i.onSuccess()
}

func (i *ResilientInterceptor) intercept(ctx context.Context, method string, req, reply any,
	cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) (retErr error) {
	probing, err := i.before()
	if err != nil {
		return err
	}
	if probing {
		// Every probe outcome must move the breaker out of half-open.
		defer func() { i.settleProbe(retErr) }()
	}
	for attempt := 1; ; attempt++ {
		callErr := invoker(ctx, method, req, reply, cc, opts...)
		if callErr == nil {
			if !probing {
				i.onSuccess()
			}
			return nil
		}
		if !retryable(callErr) || attempt >= i.cfg.MaxAttempts {
			if !probing && breakerFailure(callErr) {
				i.onFailure()
			}
			return callErr
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		delay := i.cfg.Backoff * time.Duration(1<<(attempt-1))
		if err := i.sleep(ctx, delay); err != nil {
			return err
		}
	}
}
