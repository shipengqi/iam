package policysnapshot_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/rbac"
)

type stubVersionSource struct {
	version int64
	err     error
}

func (s *stubVersionSource) ListTenants(context.Context) ([]string, error) {
	return []string{"t1"}, nil
}
func (s *stubVersionSource) LoadVersion(context.Context, string) (int64, error) {
	return s.version, s.err
}

// countingChecker 记录 Invalidate/EnsureLoaded 调用次数。
type countingChecker struct {
	invalidations int
	loads         int
	failLoad      bool
}

func (c *countingChecker) CheckWithAttributes(context.Context, string, string, string, string, string, map[string]any) (bool, error) {
	return true, nil
}
func (c *countingChecker) Evaluate(context.Context, string, string, string, string, string, map[string]any) (rbac.Decision, error) {
	return rbac.Decision{}, nil
}
func (c *countingChecker) AllRolesForSubject(context.Context, string, string) ([]string, error) {
	return nil, nil
}
func (c *countingChecker) PermissionsForSubject(context.Context, string, string) ([]string, error) {
	return nil, nil
}
func (c *countingChecker) Invalidate(string) { c.invalidations++ }
func (c *countingChecker) EnsureLoaded(context.Context, string) error {
	c.loads++
	if c.failLoad {
		return errors.New("load failed")
	}
	return nil
}
func (c *countingChecker) LoadedTenants() []string { return []string{"t1"} }

// TestReconcilerReloadsOnVersionChange 证明 DB version 变化时对账会失效+重载，
// 这是 MQ 消息丢失时的最终兜底（设计 §6.3 第 5 条）。
func TestReconcilerReloadsOnVersionChange(t *testing.T) {
	checker := &countingChecker{}
	snap := policysnapshot.New(checker)
	source := &stubVersionSource{version: 5}
	r := policysnapshot.NewReconciler(snap, source, time.Hour)

	ctx := context.Background()
	if err := r.RecordLoaded(ctx, []string{"t1"}); err != nil {
		t.Fatal(err)
	}
	// 版本未变：不重载。
	n, err := r.ReconcileOnce(ctx)
	if err != nil || n != 0 || checker.invalidations != 0 {
		t.Fatalf("unchanged reconcile = %d / %v / invalidations %d", n, err, checker.invalidations)
	}
	// RBAC 变更使版本递增：失效 + 重载。
	source.version = 6
	n, err = r.ReconcileOnce(ctx)
	if err != nil || n != 1 || checker.invalidations != 1 || checker.loads != 1 {
		t.Fatalf("changed reconcile = %d / %v / inv %d loads %d", n, err, checker.invalidations, checker.loads)
	}
	// 重载后基线更新，重复对账不再重载。
	n, err = r.ReconcileOnce(ctx)
	if err != nil || n != 0 || checker.loads != 1 {
		t.Fatalf("repeated reconcile = %d / %v / loads %d", n, err, checker.loads)
	}
}

// TestReconcilerLoadFailurePropagates 重载失败返回错误，不更新基线（下轮重试）。
func TestReconcilerLoadFailurePropagates(t *testing.T) {
	checker := &countingChecker{failLoad: true}
	snap := policysnapshot.New(checker)
	source := &stubVersionSource{version: 1}
	r := policysnapshot.NewReconciler(snap, source, time.Hour)
	ctx := context.Background()
	if err := r.RecordLoaded(ctx, []string{"t1"}); err != nil {
		t.Fatal(err)
	}
	source.version = 2
	if _, err := r.ReconcileOnce(ctx); err == nil {
		t.Fatal("reload failure must propagate")
	}
}

// TestWarmUpLoadsEveryTenant 启动预热逐租户加载，失败即返回（fail-fast）。
func TestWarmUpLoadsEveryTenant(t *testing.T) {
	checker := &countingChecker{}
	snap := policysnapshot.New(checker)
	if err := snap.WarmUp(context.Background(), []string{"t1", "t2"}); err != nil {
		t.Fatal(err)
	}
	if checker.loads != 2 {
		t.Fatalf("warmup loads = %d, want 2", checker.loads)
	}
}

// TestHandlePolicyEventSkipsStaleMessage 证明 MQ 消息版本不高于本地基线时
// 跳过重载——变更风暴下不会重复全量加载同一租户策略。
func TestHandlePolicyEventSkipsStaleMessage(t *testing.T) {
	checker := &countingChecker{}
	snap := policysnapshot.New(checker)
	source := &stubVersionSource{version: 7}
	r := policysnapshot.NewReconciler(snap, source, time.Hour)
	ctx := context.Background()
	if err := r.RecordLoaded(ctx, []string{"t1"}); err != nil {
		t.Fatal(err)
	}

	// 构造 policy.changed 消息（version=6，低于本地 7）。
	payload, _ := json.Marshal(mq.PolicyChangedPayload{TenantID: "t1", Version: 6, Reload: true})
	ev := mq.Event{Type: mq.EventPolicyChanged, TenantID: "t1", Payload: payload}
	if err := r.HandlePolicyEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if checker.invalidations != 0 || checker.loads != 0 {
		t.Fatalf("stale message must be skipped, inv=%d loads=%d", checker.invalidations, checker.loads)
	}

	// 新版本（8）必须触发失效+重载。
	source.version = 8
	payload, _ = json.Marshal(mq.PolicyChangedPayload{TenantID: "t1", Version: 8, Reload: true})
	ev.Payload = payload
	if err := r.HandlePolicyEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if checker.invalidations != 1 || checker.loads != 1 {
		t.Fatalf("new version must reload, inv=%d loads=%d", checker.invalidations, checker.loads)
	}
}
