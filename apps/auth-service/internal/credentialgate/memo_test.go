package credentialgate_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
)

type countingGate struct {
	calls int
	err   error
}

func (g *countingGate) Check(context.Context, credentialgate.Operation, credentialgate.Facts) error {
	g.calls++
	return g.err
}

func (g *countingGate) HasClientPolicy() bool { return false }

func TestMemoDeduplicatesOnlyWithinOneRequest(t *testing.T) {
	inner := &countingGate{}
	gate := credentialgate.Memoized(inner)
	facts := credentialgate.Facts{TenantID: "t1", UserID: "u1", ClientID: "c1", Scope: "openid"}

	ctx := credentialgate.WithMemo(context.Background())
	for i := 0; i < 3; i++ {
		if err := gate.Check(ctx, credentialgate.OperationIssue, facts); err != nil {
			t.Fatal(err)
		}
	}
	if inner.calls != 1 {
		t.Fatalf("same request: gate calls = %d, want 1", inner.calls)
	}

	// A different fact set must still be decided authoritatively.
	facts.Scope = "openid profile"
	if err := gate.Check(ctx, credentialgate.OperationIssue, facts); err != nil {
		t.Fatal(err)
	}
	if inner.calls != 2 {
		t.Fatalf("different facts: gate calls = %d, want 2", inner.calls)
	}

	// A fresh request has no memo.
	if err := gate.Check(credentialgate.WithMemo(context.Background()), credentialgate.OperationIssue, facts); err != nil {
		t.Fatal(err)
	}
	if inner.calls != 3 {
		t.Fatalf("new request: gate calls = %d, want 3", inner.calls)
	}

	// Contexts without a memo always call through.
	if err := gate.Check(context.Background(), credentialgate.OperationIssue, facts); err != nil {
		t.Fatal(err)
	}
	if inner.calls != 4 {
		t.Fatalf("no memo: gate calls = %d, want 4", inner.calls)
	}
}

func TestMemoKeepsDecisionsAndNilGate(t *testing.T) {
	inner := &countingGate{err: credentialgate.ErrDenied}
	gate := credentialgate.Memoized(inner)
	ctx := credentialgate.WithMemo(context.Background())
	for i := 0; i < 2; i++ {
		if err := gate.Check(ctx, credentialgate.OperationVerify, credentialgate.Facts{TenantID: "t1"}); err != credentialgate.ErrDenied {
			t.Fatalf("call %d: got %v, want ErrDenied", i, err)
		}
	}
	if inner.calls != 1 {
		t.Fatalf("failed decisions must also be reused: calls = %d", inner.calls)
	}
	if credentialgate.Memoized(nil) != nil {
		t.Fatal("nil gate must remain nil so assembly errors fail closed")
	}
}
