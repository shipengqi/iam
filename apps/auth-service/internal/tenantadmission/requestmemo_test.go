package tenantadmission

import (
	"context"
	"testing"
	"time"
)

// countingAdmission 记录真实 Admit 调用次数，用于断言 memo 是否生效。
type countingAdmission struct {
	inner  TenantAdmission
	calls  int
	byTID  map[string]int
}

func newCountingAdmission() *countingAdmission {
	source := NewMemoryTenantSource()
	// 新语义下不存在的租户必须被拒绝；memo 用例只需要两个 active 租户。
	source.Set("t_1", DefaultSnapshot("cn-north-1", 1))
	source.Set("t_2", DefaultSnapshot("cn-north-1", 1))
	return &countingAdmission{
		inner: NewService(source, "cn-north-1", time.Minute),
		byTID: map[string]int{},
	}
}

func (c *countingAdmission) Admit(ctx context.Context, tenantID string) (*Admission, error) {
	c.calls++
	c.byTID[tenantID]++
	return c.inner.Admit(ctx, tenantID)
}

func (c *countingAdmission) Invalidate(tenantID string) { c.inner.Invalidate(tenantID) }

// TestRequestMemoReusesSameTenant 证明同一请求内同租户多次 Admit 只触达底层一次。
func TestRequestMemoReusesSameTenant(t *testing.T) {
	counting := newCountingAdmission()
	svc := NewRequestMemoized(counting)
	ctx := WithRequestMemo(context.Background())

	for i := 0; i < 3; i++ {
		adm, err := svc.Admit(ctx, "t_1")
		if err != nil || adm == nil {
			t.Fatalf("admit #%d: %+v %v", i, adm, err)
		}
	}
	if counting.calls != 1 {
		t.Fatalf("inner Admit calls = %d, want 1 (memo must dedupe)", counting.calls)
	}
}

// TestRequestMemoIsolatesTenants 不同租户不得复用彼此的准入结果。
func TestRequestMemoIsolatesTenants(t *testing.T) {
	counting := newCountingAdmission()
	svc := NewRequestMemoized(counting)
	ctx := WithRequestMemo(context.Background())

	for _, tid := range []string{"t_1", "t_2", "t_1"} {
		if _, err := svc.Admit(ctx, tid); err != nil {
			t.Fatalf("admit %s: %v", tid, err)
		}
	}
	if counting.calls != 2 || counting.byTID["t_1"] != 1 || counting.byTID["t_2"] != 1 {
		t.Fatalf("calls = %d, byTenant = %v; want 2 with one per tenant", counting.calls, counting.byTID)
	}
}

// TestRequestMemoDoesNotLeakAcrossRequests 无 memo 的 ctx 每次都走完整准入——
// 这是纵深防御的核心：绕过 handler（不建 memo）的调用方无法跳过地域/新鲜度判定。
func TestRequestMemoDoesNotLeakAcrossRequests(t *testing.T) {
	counting := newCountingAdmission()
	svc := NewRequestMemoized(counting)

	for i := 0; i < 3; i++ {
		if _, err := svc.Admit(context.Background(), "t_1"); err != nil {
			t.Fatalf("admit #%d: %v", i, err)
		}
	}
	if counting.calls != 3 {
		t.Fatalf("inner Admit calls = %d, want 3 (no memo => no dedupe)", counting.calls)
	}
}

// TestRequestMemoNeverCachesFailures 失败结果不写入 memo，下次调用仍走完整准入。
func TestRequestMemoNeverCachesFailures(t *testing.T) {
	denying := NewStubAdmission()
	denying.SetErr(UnavailableDenial())
	svc := NewRequestMemoized(denying)
	ctx := WithRequestMemo(context.Background())

	for i := 0; i < 2; i++ {
		if _, err := svc.Admit(ctx, "t_1"); !IsUnavailable(err) {
			t.Fatalf("admit #%d should be denied, got %v", i, err)
		}
	}
	if denying.CallCount() != 2 {
		t.Fatalf("stub calls = %d, want 2 (failures must not be memoized)", denying.CallCount())
	}
}
