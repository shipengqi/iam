package db_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestBindTenantBindsMissingContext 可信编排边界在 context 缺失时绑定租户，
// 之后 QueryTenant/Query 的隔离防线能正常工作。
func TestBindTenantBindsMissingContext(t *testing.T) {
	base := context.Background()
	got, err := db.BindTenant(base, "t1")
	if err != nil {
		t.Fatalf("bind missing context: %v", err)
	}
	if got == base {
		t.Fatal("missing context must be replaced with a tenant-bound context")
	}
	tenant, err := db.ResolveTenant(got)
	if err != nil || tenant != "t1" {
		t.Fatalf("resolve bound tenant = %q / %v", tenant, err)
	}
}

// TestBindTenantReusesMatchingContext 已有相同租户时直接复用，不改变身份域。
func TestBindTenantReusesMatchingContext(t *testing.T) {
	base := domain.WithTenant(context.Background(), "t1")
	got, err := db.BindTenant(base, "t1")
	if err != nil {
		t.Fatalf("bind matching context: %v", err)
	}
	if got != base {
		t.Fatal("matching context must be reused, not rebound")
	}
}

// TestBindTenantRejectsConflictingContext 已有不同租户时拒绝，
// 声明的 tenantID 不能覆盖可信 context（防止跨租户调用）。
func TestBindTenantRejectsConflictingContext(t *testing.T) {
	base := domain.WithTenant(context.Background(), "t1")
	got, err := db.BindTenant(base, "t2")
	if !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("conflicting context error = %v, want ErrTenantMismatch", err)
	}
	if got != nil {
		t.Fatalf("conflicting context must not produce a usable context, got %v", got)
	}
}

// TestBindTenantRejectsSystemCall 系统豁免 context 不能承载租户级操作，
// 否则 WithSystemCall 会让 QueryTenant 丢失租户过滤。
func TestBindTenantRejectsSystemCall(t *testing.T) {
	_, err := db.BindTenant(domain.WithSystemCall(context.Background()), "t1")
	if err == nil {
		t.Fatal("system call context must not be used for tenant-scoped binding")
	}
}

func TestBindTenantRejectsEmptyTenant(t *testing.T) {
	_, err := db.BindTenant(context.Background(), "")
	if !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("empty tenant error = %v, want ErrTenantContextMissing", err)
	}
}
