package consent_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
)

func TestGrantIncrementalConsentAndRevoke(t *testing.T) {
	ctx := context.Background()
	svc := consent.New(&consent.MemoryStore{})

	if err := svc.Grant(ctx, "t1", "u1", "app1", "openid profile"); err != nil {
		t.Fatal(err)
	}
	grant, err := svc.Active(ctx, "t1", "u1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if !consent.Satisfied(grant, "openid profile") || consent.Satisfied(grant, "openid email") {
		t.Fatalf("initial grant scopes = %q", grant.Scopes)
	}

	// 新增 scope 是增量同意；原有 scope 不丢失。
	if err := svc.Grant(ctx, "t1", "u1", "app1", "openid email"); err != nil {
		t.Fatal(err)
	}
	grant, err = svc.Active(ctx, "t1", "u1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if !consent.Satisfied(grant, "openid profile email") || grant.Version != 2 {
		t.Fatalf("incremental grant = %+v", grant)
	}

	if err := svc.Revoke(ctx, "t1", "u1", "app1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Active(ctx, "t1", "u1", "app1"); !errors.Is(err, consent.ErrNoGrant) {
		t.Fatalf("revoked grant still active: %v", err)
	}
	// Revoke 幂等。
	if err := svc.Revoke(ctx, "t1", "u1", "app1"); err != nil {
		t.Fatal(err)
	}
}

func TestGateCheckerFailsClosed(t *testing.T) {
	ctx := context.Background()
	svc := consent.New(&consent.MemoryStore{})
	checker := &consent.GateChecker{
		Service: svc,
		RequiresGrant: func(context.Context, string) (bool, error) { return true, nil },
	}

	if required, satisfied, err := checker.Check(ctx, "t1", "u1", "app1", "openid"); err != nil || !required || satisfied {
		t.Fatalf("no grant = %v/%v/%v", required, satisfied, err)
	}
	if err := svc.Grant(ctx, "t1", "u1", "app1", "openid profile"); err != nil {
		t.Fatal(err)
	}
	if required, satisfied, err := checker.Check(ctx, "t1", "u1", "app1", "openid profile"); err != nil || !required || !satisfied {
		t.Fatalf("covered grant = %v/%v/%v", required, satisfied, err)
	}
	if required, satisfied, err := checker.Check(ctx, "t1", "u1", "app1", "openid email"); err != nil || !required || satisfied {
		t.Fatalf("new scope must trigger consent = %v/%v/%v", required, satisfied, err)
	}
	if err := svc.Revoke(ctx, "t1", "u1", "app1"); err != nil {
		t.Fatal(err)
	}
	if required, satisfied, err := checker.Check(ctx, "t1", "u1", "app1", "openid"); err != nil || !required || satisfied {
		t.Fatalf("revoked grant = %v/%v/%v", required, satisfied, err)
	}
}
