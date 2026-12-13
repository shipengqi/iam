package rbac_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/iam-platform/iam/packages/go/rbac"
)

// permissionStore 构造带权限码的租户策略：Code 是 OAuth scope 的取值来源，
// Resource/Action 是 Check 使用的坐标。两者必须同时给出，才能验证
// 「判定拒绝」与「scope 扣除」在同一坐标系里成立。
func permissionStore() *memStore {
	return &memStore{
		policies: map[string][]rbac.Policy{
			"t_1": {
				rbac.PolicyFromPermission("t_1", "admin", "user:read", "read", "allow"),
				rbac.PolicyFromPermission("t_1", "admin", "user:delete", "delete", "allow"),
				rbac.PolicyFromPermission("t_1", "viewer", "user:read", "read", "allow"),
			},
		},
		bindings: map[string][]rbac.RoleBinding{
			"t_1": {
				{TenantID: "t_1", Subject: "u1", Role: "admin"},
				{TenantID: "t_1", Subject: "u2", Role: "viewer"},
			},
		},
	}
}

func permissionsOf(t *testing.T, e *rbac.Enforcer, tenantID, subject string) []string {
	t.Helper()
	codes, err := e.PermissionsForSubject(context.Background(), tenantID, subject)
	if err != nil {
		t.Fatalf("PermissionsForSubject(%s): %v", subject, err)
	}
	return codes
}

// TestPermissionsForSubjectReturnsAllowCodes 是基线：直接角色与继承角色的
// allow 权限码都进入集合，结果有序且去重。
func TestPermissionsForSubjectReturnsAllowCodes(t *testing.T) {
	store := permissionStore()
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u3", Role: "junior"})
	store.hierarchy = map[string][]rbac.RoleNode{
		"t_1": {
			{ID: "1", Code: "junior", ParentID: "2", ScopeType: "tenant"},
			{ID: "2", Code: "viewer", ScopeType: "tenant"},
		},
	}
	e := rbac.New(store)

	if got, want := permissionsOf(t, e, "t_1", "u1"), []string{"user:delete", "user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("u1 codes = %v, want %v", got, want)
	}
	if got, want := permissionsOf(t, e, "t_1", "u2"), []string{"user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("u2 codes = %v, want %v", got, want)
	}
	// junior 继承 viewer：继承来的权限码同样可签发。
	if got, want := permissionsOf(t, e, "t_1", "u3"), []string{"user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("u3 codes = %v, want %v", got, want)
	}
}

// TestPermissionsForSubjectSubtractsDeny 证明 deny 策略会从结果中扣除对应
// 权限码，且扣除后与 Check 的结论一致：判定拒绝的坐标不得留在 scope 里。
func TestPermissionsForSubjectSubtractsDeny(t *testing.T) {
	store := permissionStore()
	store.policies["t_1"] = append(store.policies["t_1"],
		rbac.PolicyFromPermission("t_1", "banned", "user:delete", "delete", "deny"))
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u1", Role: "banned"})
	e := rbac.New(store)
	ctx := context.Background()

	if got, want := permissionsOf(t, e, "t_1", "u1"), []string{"user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("codes = %v, want %v (deny must remove user:delete)", got, want)
	}
	// 同一坐标在判定面也必须被拒绝，两条路径不能给出相反答案。
	if ok, err := e.Check(ctx, "t_1", "u1", "user:delete", "delete"); err != nil || ok {
		t.Fatalf("Check(user:delete) = %v, %v; want denied", ok, err)
	}
	if ok, err := e.Check(ctx, "t_1", "u1", "user:read", "read"); err != nil || !ok {
		t.Fatalf("Check(user:read) = %v, %v; want allowed", ok, err)
	}
}

// TestPermissionsForSubjectDenyUsesResourcePatterns 证明 deny 的坐标匹配与
// Check 相同：resource 走 keyMatch2，动作可声明 "*"。
func TestPermissionsForSubjectDenyUsesResourcePatterns(t *testing.T) {
	store := permissionStore()
	store.policies["t_1"] = append(store.policies["t_1"],
		rbac.Policy{TenantID: "t_1", Role: "restricted", Code: "user:*", Resource: "user:*", Action: "*", Effect: "deny"})
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u1", Role: "restricted"})
	e := rbac.New(store)

	if got := permissionsOf(t, e, "t_1", "u1"); len(got) != 0 {
		t.Fatalf("codes = %v, want empty (user:* deny covers every user coordinate)", got)
	}
}

// TestPermissionsForSubjectWildcardDenyRemovesEverything 覆盖 console:admin
// 这类全通配 deny：Check 对任意坐标都拒绝，因此不能留下任何权限码。
func TestPermissionsForSubjectWildcardDenyRemovesEverything(t *testing.T) {
	store := permissionStore()
	store.policies["t_1"] = append(store.policies["t_1"],
		rbac.PolicyFromPermission("t_1", "banned", "console:admin", "*", "deny"))
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u1", Role: "banned"})
	e := rbac.New(store)
	ctx := context.Background()

	if got := permissionsOf(t, e, "t_1", "u1"); len(got) != 0 {
		t.Fatalf("codes = %v, want empty (wildcard deny covers all coordinates)", got)
	}
	if ok, err := e.Check(ctx, "t_1", "u1", "user:read", "read"); err != nil || ok {
		t.Fatalf("Check(user:read) = %v, %v; want denied by wildcard deny", ok, err)
	}
}

// TestPermissionsForSubjectDenyWithoutCodeStillSubtracts 证明 deny 的扣除只
// 依赖坐标：没有权限码的历史 deny 行在判定面仍然生效，扣除时也不能漏掉。
func TestPermissionsForSubjectDenyWithoutCodeStillSubtracts(t *testing.T) {
	store := permissionStore()
	store.policies["t_1"] = append(store.policies["t_1"],
		rbac.Policy{TenantID: "t_1", Role: "banned", Resource: "user:delete", Action: "delete", Effect: "deny"})
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u1", Role: "banned"})
	e := rbac.New(store)

	if got, want := permissionsOf(t, e, "t_1", "u1"), []string{"user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("codes = %v, want %v (code-less deny must still subtract)", got, want)
	}
}

// TestPermissionsForSubjectIgnoresDenyFromUnheldRole 证明 deny 只对主体实际
// 持有的角色生效：把 deny 绑到别人身上不会削减当前主体的 scope。
func TestPermissionsForSubjectIgnoresDenyFromUnheldRole(t *testing.T) {
	store := permissionStore()
	store.policies["t_1"] = append(store.policies["t_1"],
		rbac.PolicyFromPermission("t_1", "banned", "user:delete", "delete", "deny"))
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u2", Role: "banned"})
	e := rbac.New(store)

	if got, want := permissionsOf(t, e, "t_1", "u1"), []string{"user:delete", "user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("u1 codes = %v, want %v", got, want)
	}
}

// TestPermissionsForSubjectEmptyOnSoD 证明租户作用域命中互斥角色时没有任何
// 权限可签发——包括经角色继承得到的互斥关系。
func TestPermissionsForSubjectEmptyOnSoD(t *testing.T) {
	store := permissionStore()
	store.exclusions = map[string][]rbac.RoleExclusion{
		"t_1": {{TenantID: "t_1", RoleA: "admin", RoleB: "auditor"}},
	}
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u1", Role: "auditor"},
		rbac.RoleBinding{TenantID: "t_1", Subject: "u4", Role: "junior"})
	store.hierarchy = map[string][]rbac.RoleNode{
		"t_1": {
			{ID: "1", Code: "junior", ParentID: "2", ScopeType: "tenant"},
			{ID: "2", Code: "auditor", ScopeType: "tenant"},
		},
	}
	e := rbac.New(store)

	for _, subject := range []string{"u1", "u4"} {
		if got := permissionsOf(t, e, "t_1", subject); len(got) != 0 {
			t.Fatalf("%s codes = %v, want empty (SoD conflict)", subject, got)
		}
	}
	// 未命中互斥的主体不受影响。
	if got, want := permissionsOf(t, e, "t_1", "u2"), []string{"user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("u2 codes = %v, want %v", got, want)
	}
}

// TestPermissionsForSubjectSoDBoundedToTenantScope 固定 SoD 的作用域边界：
// 互斥角色分别绑在不同组织时，租户级权限码集合仍然成立，因为
// CheckInOrg 只在单个作用域内拒绝，任何单一作用域都拿不到全部权限。
// 这条边界来自 ARCHITECTURE「任一互斥对命中即拒绝该作用域的全部权限」。
func TestPermissionsForSubjectSoDBoundedToTenantScope(t *testing.T) {
	store := permissionStore()
	store.exclusions = map[string][]rbac.RoleExclusion{
		"t_1": {{TenantID: "t_1", RoleA: "admin", RoleB: "auditor"}},
	}
	store.policies["t_1"] = append(store.policies["t_1"],
		rbac.PolicyFromPermission("t_1", "auditor", "audit:read", "read", "allow"))
	store.bindings["t_1"] = []rbac.RoleBinding{
		{TenantID: "t_1", Subject: "u1", Role: "admin", OrgID: "org_a"},
		{TenantID: "t_1", Subject: "u1", Role: "auditor", OrgID: "org_b"},
	}
	store.orgPaths = map[string]map[string]string{
		"t_1": {"org_a": "/org_a", "org_b": "/org_b"},
	}
	e := rbac.New(store)
	ctx := context.Background()

	if got, want := permissionsOf(t, e, "t_1", "u1"), []string{"audit:read", "user:delete", "user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("codes = %v, want %v", got, want)
	}
	// 单一组织作用域内仍按互斥规则判定：org_a 看不到 auditor 的权限码。
	if ok, err := e.CheckInOrg(ctx, "t_1", "u1", "org_a", "audit:read", "read"); err != nil || ok {
		t.Fatalf("CheckInOrg(org_a, audit:read) = %v, %v; want denied", ok, err)
	}
	if ok, err := e.CheckInOrg(ctx, "t_1", "u1", "org_a", "user:read", "read"); err != nil || !ok {
		t.Fatalf("CheckInOrg(org_a, user:read) = %v, %v; want allowed", ok, err)
	}
}
