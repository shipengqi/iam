package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func invokerCalls(fn func(int) error, calls *int) grpc.UnaryInvoker {
	return func(context.Context, string, any, any, *grpc.ClientConn, ...grpc.CallOption) error {
		*calls++
		return fn(*calls)
	}
}

func TestInterceptorDoesNotRetryBusinessRejection(t *testing.T) {
	// A business rejection is a successful RPC response with an application
	// result, so the invoker returns nil just like a generated client would.
	calls := 0
	interceptor := NewResilientInterceptor(DefaultResilienceConfig())
	err := interceptor(context.Background(), "/rpc", nil, nil, nil,
		invokerCalls(func(int) error { return nil }, &calls))
	if err != nil || calls != 1 {
		t.Fatalf("business result err = %v, calls = %d", err, calls)
	}
}

func TestInterceptorRetriesTransientFailure(t *testing.T) {
	calls := 0
	interceptor := NewResilientInterceptor(DefaultResilienceConfig(),
		WithInterceptorSleep(func(context.Context, time.Duration) error { return nil }))
	err := interceptor(context.Background(), "/rpc", nil, nil, nil,
		invokerCalls(func(call int) error {
			if call == 1 {
				return status.Error(codes.Unavailable, "down")
			}
			return nil
		}, &calls))
	if err != nil || calls != 2 {
		t.Fatalf("err = %v, calls = %d", err, calls)
	}
}

func TestInterceptorStopsAfterMaxAttempts(t *testing.T) {
	calls := 0
	interceptor := NewResilientInterceptor(DefaultResilienceConfig(),
		WithInterceptorSleep(func(context.Context, time.Duration) error { return nil }))
	err := interceptor(context.Background(), "/rpc", nil, nil, nil,
		invokerCalls(func(int) error { return status.Error(codes.Unavailable, "down") }, &calls))
	if status.Code(err) != codes.Unavailable || calls != 2 {
		t.Fatalf("err = %v, calls = %d", err, calls)
	}
}

func TestInterceptorDoesNotRetryNonTransientError(t *testing.T) {
	calls := 0
	interceptor := NewResilientInterceptor(DefaultResilienceConfig())
	err := interceptor(context.Background(), "/rpc", nil, nil, nil,
		invokerCalls(func(int) error { return status.Error(codes.InvalidArgument, "bad") }, &calls))
	if status.Code(err) != codes.InvalidArgument || calls != 1 {
		t.Fatalf("err = %v, calls = %d", err, calls)
	}
}

func TestInterceptorCircuitBreaker(t *testing.T) {
	calls := 0
	cfg := DefaultResilienceConfig()
	cfg.FailureThreshold = 2
	cfg.Cooldown = time.Minute
	now := time.Now()
	interceptor := NewResilientInterceptor(cfg,
		WithInterceptorClock(func() time.Time { return now }),
		WithInterceptorSleep(func(context.Context, time.Duration) error { return nil }))
	invokeRPC := func() error {
		return interceptor(context.Background(), "/rpc", nil, nil, nil,
			invokerCalls(func(int) error { return status.Error(codes.Unavailable, "down") }, &calls))
	}
	for i := 0; i < 2; i++ {
		if status.Code(invokeRPC()) != codes.Unavailable {
			t.Fatalf("call %d should fail", i)
		}
	}
	callsWhenOpen := calls
	if status.Code(invokeRPC()) != codes.Unavailable || calls != callsWhenOpen {
		t.Fatal("open breaker must fail fast without invoking the RPC")
	}
	now = now.Add(2 * time.Minute)
	if status.Code(invokeRPC()) != codes.Unavailable {
		t.Fatal("probe must fail")
	}
	if calls != callsWhenOpen+cfg.MaxAttempts {
		t.Fatalf("probe calls = %d", calls-callsWhenOpen)
	}
	_ = invokeRPC()
	if calls != callsWhenOpen+cfg.MaxAttempts {
		t.Fatal("breaker should reopen after failed probe")
	}
}

func TestInterceptorRespectsCanceledContext(t *testing.T) {
	calls := 0
	interceptor := NewResilientInterceptor(DefaultResilienceConfig(),
		WithInterceptorSleep(func(ctx context.Context, _ time.Duration) error { return ctx.Err() }))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := interceptor(ctx, "/rpc", nil, nil, nil,
		invokerCalls(func(int) error { return status.Error(codes.Unavailable, "down") }, &calls))
	if !errors.Is(err, context.Canceled) || calls != 1 {
		t.Fatalf("err = %v, calls = %d", err, calls)
	}
}

// TestInterceptorProbeApplicationErrorClosesBreaker covers the former
// deadlock: the half-open probe returns a non-retryable application error,
// which proves auth-service is reachable and must close the breaker.
func TestInterceptorProbeApplicationErrorClosesBreaker(t *testing.T) {
	cfg := DefaultResilienceConfig()
	cfg.FailureThreshold = 1
	cfg.Cooldown = time.Minute
	now := time.Now()
	calls := 0
	interceptor := NewResilientInterceptor(cfg,
		WithInterceptorClock(func() time.Time { return now }),
		WithInterceptorSleep(func(context.Context, time.Duration) error { return nil }))
	invoke := func(err error) error {
		return interceptor(context.Background(), "/rpc", nil, nil, nil,
			invokerCalls(func(int) error { return err }, &calls))
	}

	// Trip the breaker with a transport failure.
	if got := status.Code(invoke(status.Error(codes.Unavailable, "down"))); got != codes.Unavailable {
		t.Fatalf("open call code = %v", got)
	}
	// The probe reaches auth-service and is rejected at the application layer.
	now = now.Add(2 * time.Minute)
	if got := status.Code(invoke(status.Error(codes.InvalidArgument, "bad"))); got != codes.InvalidArgument {
		t.Fatalf("probe code = %v", got)
	}
	before := calls
	if err := invoke(nil); err != nil {
		t.Fatalf("post-probe call err = %v", err)
	}
	if calls != before+1 {
		t.Fatalf("breaker stayed half-open after application-level probe: calls = %d", calls-before)
	}
}

// TestInterceptorProbeDeadlineExceededReopensBreaker covers a timed-out probe:
// it must settle back to open, then recover once the dependency is healthy.
func TestInterceptorProbeDeadlineExceededReopensBreaker(t *testing.T) {
	cfg := DefaultResilienceConfig()
	cfg.FailureThreshold = 1
	cfg.Cooldown = time.Minute
	now := time.Now()
	calls := 0
	interceptor := NewResilientInterceptor(cfg,
		WithInterceptorClock(func() time.Time { return now }),
		WithInterceptorSleep(func(context.Context, time.Duration) error { return nil }))
	invoke := func(err error) error {
		return interceptor(context.Background(), "/rpc", nil, nil, nil,
			invokerCalls(func(int) error { return err }, &calls))
	}

	_ = invoke(status.Error(codes.Unavailable, "down"))
	now = now.Add(2 * time.Minute)
	if got := status.Code(invoke(status.Error(codes.DeadlineExceeded, "slow"))); got != codes.DeadlineExceeded {
		t.Fatalf("probe code = %v", got)
	}
	// A timed-out probe must reopen the breaker instead of pinning half-open.
	probeCalls := calls
	if got := status.Code(invoke(nil)); got != codes.Unavailable {
		t.Fatalf("breaker not reopened: code = %v", got)
	}
	if calls != probeCalls {
		t.Fatalf("reopened breaker invoked the RPC: calls = %d", calls-probeCalls)
	}
	// After another cooldown a successful probe closes the breaker again.
	now = now.Add(2 * time.Minute)
	if err := invoke(nil); err != nil {
		t.Fatalf("recovery probe err = %v", err)
	}
	before := calls
	if err := invoke(nil); err != nil {
		t.Fatalf("post-recovery call err = %v", err)
	}
	if calls != before+1 {
		t.Fatalf("breaker did not close after recovery probe: calls = %d", calls-before)
	}
}

// TestInterceptorProbeSettlesAfterCancellation covers a probe that exits on a
// canceled context/sleeper: it must still leave half-open.
func TestInterceptorProbeSettlesAfterCancellation(t *testing.T) {
	cfg := DefaultResilienceConfig()
	cfg.FailureThreshold = 1
	cfg.Cooldown = time.Minute
	now := time.Now()
	calls := 0
	var sleepErr error
	interceptor := NewResilientInterceptor(cfg,
		WithInterceptorClock(func() time.Time { return now }),
		WithInterceptorSleep(func(context.Context, time.Duration) error { return sleepErr }))
	invoke := func(err error) error {
		return interceptor(context.Background(), "/rpc", nil, nil, nil,
			invokerCalls(func(int) error { return err }, &calls))
	}

	_ = invoke(status.Error(codes.Unavailable, "down"))
	now = now.Add(2 * time.Minute)
	sleepErr = context.Canceled
	if err := invoke(status.Error(codes.Unavailable, "down")); !errors.Is(err, context.Canceled) {
		t.Fatalf("probe err = %v", err)
	}
	// A canceled probe still has to leave half-open; otherwise every later RPC
	// fails until the process restarts.
	if got := status.Code(invoke(nil)); got != codes.Unavailable {
		t.Fatalf("breaker not reopened after canceled probe: code = %v", got)
	}
}

// TestInterceptorCountsDeadlineExceededAsFailure covers the closed-state path:
// repeated deadline timeouts must trip the breaker.
func TestInterceptorCountsDeadlineExceededAsFailure(t *testing.T) {
	cfg := DefaultResilienceConfig()
	cfg.FailureThreshold = 2
	cfg.Cooldown = time.Minute
	now := time.Now()
	calls := 0
	interceptor := NewResilientInterceptor(cfg,
		WithInterceptorClock(func() time.Time { return now }),
		WithInterceptorSleep(func(context.Context, time.Duration) error { return nil }))
	invoke := func(err error) error {
		return interceptor(context.Background(), "/rpc", nil, nil, nil,
			invokerCalls(func(int) error { return err }, &calls))
	}

	for i := 0; i < 2; i++ {
		if err := invoke(context.DeadlineExceeded); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("call %d err = %v", i, err)
		}
	}
	blocked := calls
	if got := status.Code(invoke(nil)); got != codes.Unavailable {
		t.Fatalf("deadlines did not open the breaker: code = %v", got)
	}
	if calls != blocked {
		t.Fatalf("open breaker invoked the RPC: calls = %d", calls-blocked)
	}
}
