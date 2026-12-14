package rbac

import (
	"context"
	"fmt"
	"testing"
)

// boundStore 是只实现基础 PolicyStore 的测试存储，组织路径由用例显式给出。
// 它用来观察 Enforcer 内部缓存（租户快照、组织作用域 Casbin 实例、加载锁）
// 是否随租户数/作用域数无界增长。
type boundStore struct {
	policies []Policy
	bindings []RoleBinding
	orgPaths map[string]string
}

func (s *boundStore) LoadPolicies(context.Context, string) ([]Policy, error) { return s.policies, nil }
func (s *boundStore) LoadRoleBindings(context.Context, string) ([]RoleBinding, error) {
	return s.bindings, nil
}
func (s *boundStore) LoadOrgPaths(context.Context, string) (map[string]string, error) {
	return s.orgPaths, nil
}
func (s *boundStore) LoadRoleHierarchy(context.Context, string) (*RoleHierarchy, error) {
	return NewRoleHierarchy(nil), nil
}

func newBoundEnforcer(orgPaths map[string]string) *Enforcer {
	return New(&boundStore{
		policies: []Policy{{Role: "viewer", Resource: "/api/v1/users", Action: "get"}},
		bindings: []RoleBinding{{Subject: "u1", Role: "viewer"}},
		orgPaths: orgPaths,
	})
}

// TestTenantSnapshotCacheIsBounded 是 CORE-07 的回归：租户快照与加载锁都必须
// 有回收路径，否则长期运行（或被伪造 tenantID 触发）会无限堆积。
func TestTenantSnapshotCacheIsBounded(t *testing.T) {
	ctx := context.Background()
	e := newBoundEnforcer(nil)

	last := maxTenantSnapshots + 49
	for i := 0; i <= last; i++ {
		if err := e.EnsureLoaded(ctx, fmt.Sprintf("t_%05d", i)); err != nil {
			t.Fatalf("load t_%05d: %v", i, err)
		}
	}

	e.mu.RLock()
	cached := len(e.snapshots)
	_, keptOldest := e.snapshots["t_00000"]
	_, keptNewest := e.snapshots[fmt.Sprintf("t_%05d", last)]
	e.mu.RUnlock()

	if cached > maxTenantSnapshots {
		t.Fatalf("cached tenant snapshots = %d, want <= %d", cached, maxTenantSnapshots)
	}
	if keptOldest {
		t.Fatal("least recently used snapshot should have been evicted")
	}
	if !keptNewest {
		t.Fatal("newly published snapshot must stay cached")
	}
	if got := e.loadLocks.size(); got != 0 {
		t.Fatalf("idle load locks = %d, want 0 (entries must be reclaimed)", got)
	}
	// 淘汰不影响判定：被淘汰的租户下一次判定重新按权威版本加载。
	if ok, err := e.Check(ctx, "t_00000", "u1", "/api/v1/users", "get"); err != nil || !ok {
		t.Fatalf("check after eviction = %v / %v, want allowed", ok, err)
	}
	if e.loadLocks.size() != 0 {
		t.Fatalf("idle load locks after reload = %d, want 0", e.loadLocks.size())
	}
}

// TestUnknownOrgScopeFallsBackToTenantScope 证明未登记的组织作用域被归一为
// 租户级作用域：判定结果不变，但缓存不再随外部传入的任意字符串增长。
func TestUnknownOrgScopeFallsBackToTenantScope(t *testing.T) {
	ctx := context.Background()
	e := newBoundEnforcer(map[string]string{"org_a": "/org_a"})

	if ok, err := e.CheckInOrg(ctx, "t_1", "u1", "org_a", "/api/v1/users", "get"); err != nil || !ok {
		t.Fatalf("known org check = %v / %v, want allowed", ok, err)
	}
	for i := 0; i < 100; i++ {
		orgID := fmt.Sprintf("org_bogus_%03d", i)
		if ok, err := e.CheckInOrg(ctx, "t_1", "u1", orgID, "/api/v1/users", "get"); err != nil || !ok {
			t.Fatalf("unknown org %s = %v / %v, want tenant-scope result", orgID, ok, err)
		}
	}

	snap, err := e.getSnapshot(ctx, "t_1")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	snap.mu.RLock()
	cached := len(snap.enforcers)
	snap.mu.RUnlock()
	if cached != 2 {
		t.Fatalf("scoped enforcers = %d, want 2 (tenant scope + org_a)", cached)
	}
}

// TestOrgEnforcerCacheIsBounded 覆盖没有组织树的适配器：它无法把未知组织
// 归一（精确组织绑定仍需生效），因此作用域缓存必须有硬上限。
func TestOrgEnforcerCacheIsBounded(t *testing.T) {
	ctx := context.Background()
	e := newBoundEnforcer(nil)

	for i := 0; i < maxScopeEnforcers+200; i++ {
		orgID := fmt.Sprintf("org_%05d", i)
		if _, err := e.CheckInOrg(ctx, "t_1", "u1", orgID, "/api/v1/users", "get"); err != nil {
			t.Fatalf("check %s: %v", orgID, err)
		}
	}

	snap, err := e.getSnapshot(ctx, "t_1")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	snap.mu.RLock()
	cached := len(snap.enforcers)
	snap.mu.RUnlock()
	if cached > maxScopeEnforcers {
		t.Fatalf("scoped enforcers = %d, want <= %d", cached, maxScopeEnforcers)
	}
}
