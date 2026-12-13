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
	version  int64
	err      error
	versions map[string]int64
	errs     map[string]error
	calls    map[string]int
}

func (s *stubVersionSource) ListTenants(context.Context) ([]string, error) {
	return []string{"t1"}, nil
}

func (s *stubVersionSource) LoadVersion(_ context.Context, tenantID string) (int64, error) {
	if s.calls == nil {
		s.calls = map[string]int{}
	}
	s.calls[tenantID]++
	if err, ok := s.errs[tenantID]; ok {
		return 0, err
	}
	if v, ok := s.versions[tenantID]; ok {
		return v, nil
	}
	return s.version, s.err
}

func (s *stubVersionSource) versionCalls(tenantID string) int {
	if s.calls == nil {
		return 0
	}
	return s.calls[tenantID]
}

// countingChecker 记录 Invalidate/EnsureLoaded 调用次数（总体与按租户）。
type countingChecker struct {
	invalidations  int
	loads          int
	failLoad       bool
	loaded         []string
	loadsFor       map[string]int
	invalidatedFor []string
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
func (c *countingChecker) Invalidate(tenantID string) {
	c.invalidations++
	c.invalidatedFor = append(c.invalidatedFor, tenantID)
}
func (c *countingChecker) EnsureLoaded(_ context.Context, tenantID string) error {
	c.loads++
	if c.loadsFor == nil {
		c.loadsFor = map[string]int{}
	}
	c.loadsFor[tenantID]++
	if c.failLoad {
		return errors.New("load failed")
	}
	return nil
}

// LoadedTenants 默认报告 t1；需要精确集合的用例显式赋 loaded（含空切片）。
func (c *countingChecker) LoadedTenants() []string {
	if c.loaded != nil {
		return c.loaded
	}
	return []string{"t1"}
}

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

// TestReconcileContinuesPastTenantError 证明单个租户读版本失败不再中断整轮
// 对账：其余租户仍照常重载，错误合并返回（AUTH-14）。
func TestReconcileContinuesPastTenantError(t *testing.T) {
	checker := &countingChecker{loaded: []string{}}
	snap := policysnapshot.New(checker)
	source := &stubVersionSource{versions: map[string]int64{"t1": 3, "t2": 3}}
	r := policysnapshot.NewReconciler(snap, source, time.Hour)
	ctx := context.Background()
	if err := r.RecordLoaded(ctx, []string{"t1", "t2"}); err != nil {
		t.Fatal(err)
	}

	// t1 版本读取持续失败，t2 同时发生策略变更。
	source.errs = map[string]error{"t1": errors.New("primary db down")}
	source.versions["t2"] = 4
	n, err := r.ReconcileOnce(ctx)
	if err == nil {
		t.Fatal("per-tenant error must be reported")
	}
	if n != 1 || checker.loadsFor["t2"] != 1 {
		t.Fatalf("t2 must still reload: reloaded=%d loads=%v", n, checker.loadsFor)
	}
	if checker.loadsFor["t1"] != 0 {
		t.Fatalf("failed tenant must not load, loads=%v", checker.loadsFor)
	}

	// 故障恢复后基线仍然有效：版本未变不重载，也不会重复报错。
	delete(source.errs, "t1")
	n, err = r.ReconcileOnce(ctx)
	if err != nil || n != 0 {
		t.Fatalf("recovered reconcile = %d / %v, want 0 / nil", n, err)
	}
}

// TestReconcileDropsGoneTenant 证明软删除租户只被丢弃一次：清掉基线与快照，
// 之后不再查询它，其余租户继续对账（AUTH-14）。
func TestReconcileDropsGoneTenant(t *testing.T) {
	checker := &countingChecker{loaded: []string{"t1", "t2"}}
	snap := policysnapshot.New(checker)
	source := &stubVersionSource{versions: map[string]int64{"t1": 5, "t2": 5}}
	r := policysnapshot.NewReconciler(snap, source, time.Hour)
	ctx := context.Background()
	if err := r.RecordLoaded(ctx, []string{"t1", "t2"}); err != nil {
		t.Fatal(err)
	}

	// t1 被软删除：LoadVersion 返回 ErrTenantGone，t2 同时发生策略变更。
	source.errs = map[string]error{"t1": policysnapshot.ErrTenantGone}
	source.versions["t2"] = 6
	n, err := r.ReconcileOnce(ctx)
	if err != nil || n != 1 {
		t.Fatalf("gone tenant reconcile = %d / %v, want 1 / nil", n, err)
	}
	if checker.loadsFor["t1"] != 0 {
		t.Fatalf("gone tenant must not be reloaded, loads=%v", checker.loadsFor)
	}
	if got := countOf(checker.invalidatedFor, "t1"); got != 1 {
		t.Fatalf("gone tenant invalidation = %d, want 1", got)
	}

	// 快照已不再持有 t1：下一轮不应再为它查版本（基线已清除）。
	checker.loaded = []string{"t2"}
	before := source.versionCalls("t1")
	if _, err := r.ReconcileOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if after := source.versionCalls("t1"); after != before {
		t.Fatalf("gone tenant queried again: before=%d after=%d", before, after)
	}
}

// TestReconcileAdoptsLoadedTenantWithoutBaseline 证明启动后才出现、经请求路径
// 加载、但 MQ 提示丢失的租户也会被对账：LoadedTenants 与基线取并集（AUTH-14）。
func TestReconcileAdoptsLoadedTenantWithoutBaseline(t *testing.T) {
	checker := &countingChecker{loaded: []string{"t-new"}}
	snap := policysnapshot.New(checker)
	source := &stubVersionSource{versions: map[string]int64{"t-new": 1}}
	r := policysnapshot.NewReconciler(snap, source, time.Hour)
	ctx := context.Background()

	// 基线未知：先失效重载一次，把 DB 版本记为基线。
	n, err := r.ReconcileOnce(ctx)
	if err != nil || n != 1 || checker.loadsFor["t-new"] != 1 {
		t.Fatalf("adopt = %d / %v / loads %v, want 1 reload", n, err, checker.loadsFor)
	}
	// 基线已建立：版本未变不重载。
	n, err = r.ReconcileOnce(ctx)
	if err != nil || n != 0 || checker.loadsFor["t-new"] != 1 {
		t.Fatalf("steady = %d / %v / loads %v, want no reload", n, err, checker.loadsFor)
	}
	// MQ 提示丢失后的策略变更由对账兜底。
	source.versions["t-new"] = 2
	n, err = r.ReconcileOnce(ctx)
	if err != nil || n != 1 || checker.loadsFor["t-new"] != 2 {
		t.Fatalf("drift = %d / %v / loads %v, want reload", n, err, checker.loadsFor)
	}
}

// TestRecordLoadedSkipsGoneTenant 启动期租户在预热后被删除：记录基线跳过它，
// 不让整个启动失败。
func TestRecordLoadedSkipsGoneTenant(t *testing.T) {
	checker := &countingChecker{loaded: []string{}}
	snap := policysnapshot.New(checker)
	source := &stubVersionSource{
		versions: map[string]int64{"t2": 1},
		errs:     map[string]error{"t1": policysnapshot.ErrTenantGone},
	}
	r := policysnapshot.NewReconciler(snap, source, time.Hour)
	ctx := context.Background()
	if err := r.RecordLoaded(ctx, []string{"t1", "t2"}); err != nil {
		t.Fatalf("gone tenant must not fail baseline recording: %v", err)
	}
	if n, err := r.ReconcileOnce(ctx); err != nil || n != 0 {
		t.Fatalf("reconcile after skipped baseline = %d / %v", n, err)
	}
}

// TestHandlePolicyEventDropsGoneTenant MQ 提示对应已删除租户：加载失败经
// ErrTenantGone 判定后丢弃基线并返回成功，避免消息被无限重投。
func TestHandlePolicyEventDropsGoneTenant(t *testing.T) {
	checker := &countingChecker{failLoad: true, loaded: []string{}}
	snap := policysnapshot.New(checker)
	source := &stubVersionSource{errs: map[string]error{"t-gone": policysnapshot.ErrTenantGone}}
	r := policysnapshot.NewReconciler(snap, source, time.Hour)
	ctx := context.Background()

	payload, _ := json.Marshal(mq.PolicyChangedPayload{TenantID: "t-gone", Version: 2, Reload: true})
	ev := mq.Event{Type: mq.EventPolicyChanged, TenantID: "t-gone", Payload: payload}
	if err := r.HandlePolicyEvent(ctx, ev); err != nil {
		t.Fatalf("gone tenant event must not return error: %v", err)
	}
	if checker.loads != 1 {
		t.Fatalf("event should attempt one load, loads=%d", checker.loads)
	}
	// 基线未建立：后续对账不再查询该租户（LoadedTenants 为空）。
	if n, err := r.ReconcileOnce(ctx); err != nil || n != 0 {
		t.Fatalf("reconcile after gone event = %d / %v", n, err)
	}
}

func countOf(items []string, want string) int {
	n := 0
	for _, item := range items {
		if item == want {
			n++
		}
	}
	return n
}
