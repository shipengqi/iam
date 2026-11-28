package db_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

func TestResolveTenantRequiresContext(t *testing.T) {
	_, err := db.ResolveTenant(context.Background())
	if !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("expected ErrTenantContextMissing, got %v", err)
	}
}

func TestResolveTenantReadsTenantID(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_001")
	got, err := db.ResolveTenant(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "t_001" {
		t.Fatalf("got %q, want t_001", got)
	}
}

func TestResolveTenantSystemCallBypasses(t *testing.T) {
	got, err := db.ResolveTenant(domain.WithSystemCall(context.Background()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "" {
		t.Fatalf("system call should return empty tenant, got %q", got)
	}
}
