package credentialrevocation

import (
	"context"
	"errors"
	"testing"
	"time"

	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type fakeRevocations struct {
	userErr    error
	sessionErr error
	jtiErr     error
	userCalls  int
	lastTTL    time.Duration
}

func (f *fakeRevocations) RevokeUser(_ context.Context, _, _ string, ttl time.Duration) error {
	f.userCalls++
	f.lastTTL = ttl
	return f.userErr
}

func (f *fakeRevocations) RevokeSession(_ context.Context, _, _ string, _ time.Duration) error {
	return f.sessionErr
}

func (f *fakeRevocations) RevokeFamily(_ context.Context, _, _ string, _ time.Duration) error {
	return nil
}

func (f *fakeRevocations) RevokeJTI(_ context.Context, _ string, _ time.Duration) error {
	return f.jtiErr
}

type fakeSessions struct {
	err       error
	lastByHand string
}

func (f *fakeSessions) DeleteByHandle(_ context.Context, _, handle string) error {
	f.lastByHand = handle
	return nil
}

func (f *fakeSessions) DeleteUserSessions(_ context.Context, _, _ string) error { return f.err }

func TestRedisSinkCriticalFailureIsUnavailable(t *testing.T) {
	down := errors.New("redis down")
	sink := NewRedisSink(&fakeRevocations{userErr: down}, &fakeSessions{})
	err := sink.RevokeUser(context.Background(), platformcred.Scope{TenantID: "t1", UserID: "u1"}, time.Hour)
	if !errors.Is(err, down) {
		t.Fatalf("critical failure must propagate to module, got %v", err)
	}
}

func TestRedisSinkNilStoreFailsClosed(t *testing.T) {
	sink := NewRedisSink(nil, nil)
	if err := sink.RevokeUser(context.Background(), platformcred.Scope{TenantID: "t1", UserID: "u1"}, time.Hour); !errors.Is(err, platformcred.ErrUnavailable) {
		t.Fatalf("nil revocation store must be unavailable, got %v", err)
	}
	if err := sink.DeleteUserSessions(context.Background(), platformcred.Scope{TenantID: "t1", UserID: "u1"}); err == nil {
		t.Fatal("nil session store must fail")
	}
}

func TestRedisSinkDelegatesAllFourSteps(t *testing.T) {
	rev := &fakeRevocations{}
	sessions := &fakeSessions{}
	sink := NewRedisSink(rev, sessions)
	scope := platformcred.Scope{TenantID: "t1", UserID: "u1", SessionID: "s1", JTI: "j1"}
	ctx := context.Background()
	if err := sink.RevokeUser(ctx, scope, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := sink.DeleteUserSessions(ctx, scope); err != nil {
		t.Fatal(err)
	}
	if err := sink.RevokeSession(ctx, scope, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := sink.RevokeJTI(ctx, scope, time.Hour); err != nil {
		t.Fatal(err)
	}
	if rev.userCalls != 1 || rev.lastTTL != time.Hour {
		t.Fatalf("user revoke calls=%d ttl=%v", rev.userCalls, rev.lastTTL)
	}
}

func TestModuleUsesRedisSinkOrderAndFailClosed(t *testing.T) {
	rev := &fakeRevocations{}
	sink := NewRedisSink(rev, &fakeSessions{})
	svc := platformcred.New(sink, nil, time.Hour)
	scope := platformcred.Scope{TenantID: "t1", UserID: "u1", SessionID: "s1", JTI: "j1",
		Target: platformcred.TargetSession, Reason: platformcred.ReasonLogout}
	if err := svc.Revoke(context.Background(), scope); err != nil {
		t.Fatalf("Revoke through RedisSink: %v", err)
	}
	if rev.userCalls != 0 {
		t.Fatalf("session-scoped revoke must not write user marker, got %d", rev.userCalls)
	}
	rev.sessionErr = errors.New("redis down")
	err := svc.Revoke(context.Background(), scope)
	api, ok := err.(*response.APIError)
	if !ok || api.HTTPStatus != 503 || api.Code != response.CodeStateUnavailable {
		t.Fatalf("critical failure through RedisSink must be 503, got %v", err)
	}
}
