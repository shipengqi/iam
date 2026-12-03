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
