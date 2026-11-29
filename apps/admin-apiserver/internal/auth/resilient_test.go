package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeAuthClient struct {
	calls int
	fn    func(call int) error
	resp  *authpb.ValidateTokenResponse
}

func (f *fakeAuthClient) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	f.calls++
	if f.fn != nil {
		if err := f.fn(f.calls); err != nil {
			return nil, err
		}
	}
	return f.resp, nil
}

func (f *fakeAuthClient) GetSession(context.Context, *authpb.GetSessionRequest, ...grpc.CallOption) (*authpb.GetSessionResponse, error) {
	return nil, nil
}
func (f *fakeAuthClient) CheckUsers(context.Context, *authpb.CheckUsersRequest, ...grpc.CallOption) (*authpb.CheckUsersResponse, error) {
	return nil, nil
}
func (f *fakeAuthClient) RevokeUserTokens(context.Context, *authpb.RevokeUserTokensRequest, ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error) {
	return &authpb.RevokeUserTokensResponse{Revoked: true}, nil
}
func (f *fakeAuthClient) ClearLockout(context.Context, *authpb.ClearLockoutRequest, ...grpc.CallOption) (*authpb.ClearLockoutResponse, error) {
	return &authpb.ClearLockoutResponse{Cleared: true}, nil
}
func (f *fakeAuthClient) Authorize(context.Context, *authpb.AuthorizeRequest, ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{Allowed: true}, nil
}

func newTestResilient(inner *fakeAuthClient, cfg ResilienceConfig) *ResilientClient {
	c := NewResilientClient(inner, cfg)
	c.sleep = func(context.Context, time.Duration) error { return nil }
	return c
}

func TestResilientClientDoesNotRetryBusinessRejection(t *testing.T) {
	inner := &fakeAuthClient{resp: &authpb.ValidateTokenResponse{Valid: false, ErrorCode: "TOKEN_REVOKED"}}
	client := newTestResilient(inner, DefaultResilienceConfig())
	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{Token: "jwt"})
	if err != nil || resp.GetErrorCode() != "TOKEN_REVOKED" {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}
	if inner.calls != 1 {
		t.Fatalf("business rejection retried %d times", inner.calls)
	}
}

func TestResilientClientRetriesTransientFailure(t *testing.T) {
	inner := &fakeAuthClient{fn: func(call int) error {
		if call == 1 {
			return status.Error(codes.Unavailable, "down")
		}
		return nil
	}, resp: &authpb.ValidateTokenResponse{Valid: true, UserId: "u1"}}
	client := newTestResilient(inner, DefaultResilienceConfig())
	resp, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{Token: "jwt"})
	if err != nil || !resp.GetValid() || inner.calls != 2 {
		t.Fatalf("resp = %+v, err = %v, calls = %d", resp, err, inner.calls)
	}
}

func TestResilientClientStopsAfterMaxAttempts(t *testing.T) {
	inner := &fakeAuthClient{fn: func(int) error { return status.Error(codes.Unavailable, "down") }}
	client := newTestResilient(inner, DefaultResilienceConfig())
	_, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{Token: "jwt"})
	if status.Code(err) != codes.Unavailable || inner.calls != 2 {
		t.Fatalf("err = %v, calls = %d", err, inner.calls)
	}
}

func TestResilientClientDoesNotRetryNonTransientError(t *testing.T) {
	inner := &fakeAuthClient{fn: func(int) error { return status.Error(codes.InvalidArgument, "bad") }}
	client := newTestResilient(inner, DefaultResilienceConfig())
	_, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{Token: "jwt"})
	if status.Code(err) != codes.InvalidArgument || inner.calls != 1 {
		t.Fatalf("err = %v, calls = %d", err, inner.calls)
	}
}

func TestResilientClientCircuitBreaker(t *testing.T) {
	inner := &fakeAuthClient{fn: func(int) error { return status.Error(codes.Unavailable, "down") }}
	cfg := DefaultResilienceConfig()
	cfg.FailureThreshold = 2
	cfg.Cooldown = time.Minute
	client := newTestResilient(inner, cfg)
	now := time.Now()
	client.now = func() time.Time { return now }

	for i := 0; i < 2; i++ {
		if _, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{}); status.Code(err) != codes.Unavailable {
			t.Fatalf("call %d err = %v", i, err)
		}
	}
	callsWhenOpen := inner.calls
	if _, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("open breaker err = %v", err)
	}
	if inner.calls != callsWhenOpen {
		t.Fatal("open breaker should fail fast without RPC")
	}

	// 冷却结束后允许一次探测；探测失败重新打开。
	now = now.Add(2 * time.Minute)
	if _, err := client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("probe err = %v", err)
	}
	if inner.calls != callsWhenOpen+cfg.MaxAttempts {
		t.Fatalf("probe calls = %d", inner.calls-callsWhenOpen)
	}
	_, _ = client.ValidateToken(context.Background(), &authpb.ValidateTokenRequest{})
	if inner.calls != callsWhenOpen+cfg.MaxAttempts {
		t.Fatal("breaker should reopen after failed probe")
	}
}

func TestResilientClientRespectsCanceledContext(t *testing.T) {
	inner := &fakeAuthClient{fn: func(int) error { return status.Error(codes.Unavailable, "down") }}
	client := newTestResilient(inner, DefaultResilienceConfig())
	client.sleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := client.ValidateToken(ctx, &authpb.ValidateTokenRequest{})
	if !errors.Is(err, context.Canceled) || inner.calls != 1 {
		t.Fatalf("err = %v, calls = %d", err, inner.calls)
	}
}
