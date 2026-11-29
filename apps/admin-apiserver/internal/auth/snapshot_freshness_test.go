package auth_test

import (
	"sync/atomic"
	"testing"

	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
)

type countingInvalidator struct {
	calls atomic.Int64
	last  atomic.Value
}

func (c *countingInvalidator) Invalidate(tenantID string) {
	c.calls.Add(1)
	c.last.Store(tenantID)
}

// Freshness 的 interface 是一个 Invalidate → N 个 adapter，验证 leverage 与 locality。

func TestFreshnessInvalidatesAllAdapters(t *testing.T) {
	a, b, c := &countingInvalidator{}, &countingInvalidator{}, &countingInvalidator{}
	f := internalauth.NewSnapshotFreshness(a, b)
	f.Register(c, nil) // nil 被忽略

	f.Invalidate("t_1")

	for i, adapter := range []*countingInvalidator{a, b, c} {
		if got := adapter.calls.Load(); got != 1 {
			t.Fatalf("adapter %d calls = %d, want 1", i, got)
		}
		if got := adapter.last.Load(); got != "t_1" {
			t.Fatalf("adapter %d tenant = %v, want t_1", i, got)
		}
	}
}

func TestFreshnessRegisterAfterConstruction(t *testing.T) {
	f := internalauth.NewSnapshotFreshness()
	late := &countingInvalidator{}
	f.Register(late)
	f.Invalidate("t_2")
	if got := late.calls.Load(); got != 1 {
		t.Fatalf("late adapter calls = %d, want 1", got)
	}
}

func TestFreshnessIgnoresEmptyTenantAndNil(t *testing.T) {
	a := &countingInvalidator{}
	f := internalauth.NewSnapshotFreshness(a)
	f.Invalidate("")
	f.Invalidate("t_1")
	if got := a.calls.Load(); got != 1 {
		t.Fatalf("calls = %d, want 1 (empty tenant ignored)", got)
	}
	// nil freshness 是安全 no-op（装配未注入时）。
	var nilF *internalauth.SnapshotFreshness
	nilF.Invalidate("t_1")
}
