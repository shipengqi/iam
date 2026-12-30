package rbac_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// scopedPermissionStore 是带组织树、角色继承和互斥规则的最小策略集。
// 角色权限码同时作为 Check 坐标，便于验证签发集合与判定结论同源。
func scopedPermissionStore() *memStore {
	return &memStore{
		policies: map[string][]rbac.Policy{
			"t_1": {
				rbac.PolicyFromPermission("t_1", "admin", "user:read", "read", "allow"),
				rbac.PolicyFromPermission("t_1", "admin", "user:delete", "delete", "allow"),
				rbac.PolicyFromPermission("t_1", "manager", "user:read", "read", "allow"),
				rbac.PolicyFromPermission("t_1", "auditor", "audit:read", "read", "allow"),
				rbac.PolicyFromPermission("t_1", "viewer", "user:read", "read", "allow"),
				rbac.PolicyFromPermission("t_1", "blocked", "user:read", "read", "deny"),
			},
		},
		orgPaths: map[string]map[string]string{
			"t_1": {"root": "/root", "a": "/root/a", "a1": "/root/a/a1", "b": "/root/b"},
		},
		hierarchy: map[string][]rbac.RoleNode{
			"t_1": {
				{ID: "admin", Code: "admin", ScopeType: domain.ScopeTenant},
				{ID: "manager", Code: "manager", ScopeType: domain.ScopeOrganization},
				{ID: "auditor", Code: "auditor", ScopeType: domain.ScopeOrganization},
				{ID: "viewer", Code: "viewer", ScopeType: domain.ScopeOrganization},
				{ID: "blocked", Code: "blocked", ScopeType: domain.ScopeOrganization},
				{ID: "junior", Code: "junior", ParentID: "auditor", ScopeType: domain.ScopeOrganization},
			},
		},
	}
}

// TestPermissionsForSubjectSoDExpandsInheritedAncestors 证明签发侧与运行时
// 一样把兼容继承祖先算入生效角色：admin 与经 junior 继承的 auditor 互斥。
func TestPermissionsForSubjectSoDExpandsInheritedAncestors(t *testing.T) {
	store := scopedPermissionStore()
	store.exclusions = map[string][]rbac.RoleExclusion{
		"t_1": {{TenantID: "t_1", RoleA: "admin", RoleB: "auditor"}},
	}
	store.bindings = map[string][]rbac.RoleBinding{
		"t_1": {
			{TenantID: "t_1", Subject: "u1", Role: "admin"},
			{TenantID: "t_1", Subject: "u1", Role: "junior"},
		},
	}
	e := rbac.New(store)
	ctx := context.Background()

	if got := permissionsOf(t, e, "t_1", "u1"); len(got) != 0 {
		t.Fatalf("codes = %v, want empty (inherited SoD conflict)", got)
	}
	if ok, err := e.Check(ctx, "t_1", "u1", "user:read", "read"); err != nil || ok {
		t.Fatalf("Check(user:read) = %v, %v; want denied by inherited SoD", ok, err)
	}
}

// TestPermissionsForSubjectSoDWithinSingleOrganization 固定同一组织内互斥
// 的结果：该组织作用域不产生任何可签发权限码，也不存在其它可用作用域。
func TestPermissionsForSubjectSoDWithinSingleOrganization(t *testing.T) {
	store := scopedPermissionStore()
	store.exclusions = map[string][]rbac.RoleExclusion{
		"t_1": {{TenantID: "t_1", RoleA: "admin", RoleB: "auditor"}},
	}
	store.bindings = map[string][]rbac.RoleBinding{
		"t_1": {
			{TenantID: "t_1", Subject: "u1", Role: "admin", OrgID: "a"},
			{TenantID: "t_1", Subject: "u1", Role: "auditor", OrgID: "a"},
		},
	}
	e := rbac.New(store)
	ctx := context.Background()

	if got := permissionsOf(t, e, "t_1", "u1"); len(got) != 0 {
		t.Fatalf("codes = %v, want empty (same-org SoD)", got)
	}
	if ok, err := e.CheckInOrg(ctx, "t_1", "u1", "a", "user:read", "read"); err != nil || ok {
		t.Fatalf("CheckInOrg(a, user:read) = %v, %v; want denied", ok, err)
	}
}

// TestPermissionsForSubjectCrossOrgDenyIsScoped 证明组织 B 上的 deny 只拒绝 B，
// 不会把组织 A 上允许的权限码从签发集合里扣掉；运行时结论与签发集合一致。
func TestPermissionsForSubjectCrossOrgDenyIsScoped(t *testing.T) {
	store := scopedPermissionStore()
	store.bindings = map[string][]rbac.RoleBinding{
		"t_1": {
			{TenantID: "t_1", Subject: "u1", Role: "admin", OrgID: "a"},
			{TenantID: "t_1", Subject: "u1", Role: "blocked", OrgID: "b"},
		},
	}
	e := rbac.New(store)
	ctx := context.Background()

	want := []string{"user:delete", "user:read"}
	if got := permissionsOf(t, e, "t_1", "u1"); !reflect.DeepEqual(got, want) {
		t.Fatalf("codes = %v, want %v (deny in b must not remove grant in a)", got, want)
	}
	if ok, err := e.CheckInOrg(ctx, "t_1", "u1", "a", "user:read", "read"); err != nil || !ok {
		t.Fatalf("CheckInOrg(a, user:read) = %v, %v; want allowed", ok, err)
	}
	if ok, err := e.CheckInOrg(ctx, "t_1", "u1", "b", "user:read", "read"); err != nil || ok {
		t.Fatalf("CheckInOrg(b, user:read) = %v, %v; want denied", ok, err)
	}
}

// TestPermissionsForSubjectInheritedSoDBoundedToOrganization 覆盖继承绑定下
// 的局部互斥：manager 从 root 向下继承，auditor 只绑在 a1；a1 失效，但 root
// 与 a 仍能签出 manager 的权限码，a1 独有的权限码不会进入集合。
func TestPermissionsForSubjectInheritedSoDBoundedToOrganization(t *testing.T) {
	store := scopedPermissionStore()
	store.exclusions = map[string][]rbac.RoleExclusion{
		"t_1": {{TenantID: "t_1", RoleA: "auditor", RoleB: "manager"}},
	}
	store.bindings = map[string][]rbac.RoleBinding{
		"t_1": {
			{TenantID: "t_1", Subject: "u1", Role: "manager", OrgID: "root", Inherit: true},
			{TenantID: "t_1", Subject: "u1", Role: "auditor", OrgID: "a1"},
		},
	}
	e := rbac.New(store)
	ctx := context.Background()

	if got, want := permissionsOf(t, e, "t_1", "u1"), []string{"user:read"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("codes = %v, want %v", got, want)
	}
	if ok, err := e.CheckInOrg(ctx, "t_1", "u1", "a", "user:read", "read"); err != nil || !ok {
		t.Fatalf("CheckInOrg(a, user:read) = %v, %v; want allowed", ok, err)
	}
	if ok, err := e.CheckInOrg(ctx, "t_1", "u1", "a1", "user:read", "read"); err != nil || ok {
		t.Fatalf("CheckInOrg(a1, user:read) = %v, %v; want denied by SoD", ok, err)
	}
}

// TestPermissionsForSubjectTenantSoDSuppressesOrgPermissions 固定契约的例外：
// 租户作用域命中 SoD 时不签发任何业务权限码，即使组织作用域仍有可用角色。
func TestPermissionsForSubjectTenantSoDSuppressesOrgPermissions(t *testing.T) {
	store := scopedPermissionStore()
	store.exclusions = map[string][]rbac.RoleExclusion{
		"t_1": {{TenantID: "t_1", RoleA: "admin", RoleB: "auditor"}},
	}
	store.bindings = map[string][]rbac.RoleBinding{
		"t_1": {
			{TenantID: "t_1", Subject: "u1", Role: "admin"},
			{TenantID: "t_1", Subject: "u1", Role: "auditor"},
			{TenantID: "t_1", Subject: "u1", Role: "viewer", OrgID: "a"},
		},
	}
	e := rbac.New(store)

	if got := permissionsOf(t, e, "t_1", "u1"); len(got) != 0 {
		t.Fatalf("codes = %v, want empty (tenant-scope SoD suppresses issuance)", got)
	}
}

// TestBindingConflictMatchesRuntimeScopeRules 覆盖写侧判定需要的组织重叠、
// 继承祖先与既有冲突边界。
func TestBindingConflictMatchesRuntimeScopeRules(t *testing.T) {
	// 组织树：
	//   root
	//   ├── a
	//   │   └── a1
	//   └── b
	//       └── b1
	view := rbac.PolicyView{
		Bindings: []rbac.RoleBinding{
			{TenantID: "t_1", Subject: "u1", Role: "admin", OrgID: "a"},
			{TenantID: "t_1", Subject: "u1", Role: "junior", OrgID: "a"},
			{TenantID: "t_1", Subject: "u1", Role: "manager", OrgID: "b", Inherit: true},
		},
		OrgPaths: map[string]string{
			"root": "/root", "a": "/root/a", "a1": "/root/a/a1", "b": "/root/b", "b1": "/root/b/b1",
		},
		RoleHierarchy: rbac.NewRoleHierarchy([]rbac.RoleNode{
			{ID: "admin", Code: "admin", ScopeType: domain.ScopeOrganization},
			{ID: "auditor", Code: "auditor", ScopeType: domain.ScopeOrganization},
			{ID: "manager", Code: "manager", ScopeType: domain.ScopeOrganization},
			{ID: "viewer", Code: "viewer", ScopeType: domain.ScopeOrganization},
			{ID: "junior", Code: "junior", ParentID: "auditor", ScopeType: domain.ScopeOrganization},
		}),
		Exclusions: []rbac.RoleExclusion{
			{TenantID: "t_1", RoleA: "admin", RoleB: "auditor"},
			{TenantID: "t_1", RoleA: "manager", RoleB: "auditor"},
		},
	}
	cases := []struct {
		name     string
		role     string
		orgID    string
		inherit  bool
		conflict bool
	}{
		{name: "same organization", role: "auditor", orgID: "a", conflict: true},
		{name: "disjoint organization child without inherit", role: "auditor", orgID: "a1", conflict: false},
		{name: "inherited existing binding reaches child", role: "auditor", orgID: "b1", conflict: true},
		{name: "non-inheriting parent binding stays disjoint", role: "auditor", orgID: "root", conflict: false},
		{name: "inheriting parent binding overlaps child organization", role: "auditor", orgID: "root", inherit: true, conflict: true},
		{name: "tenant binding overlaps every organization", role: "auditor", orgID: "", conflict: true},
		{name: "new role inherits excluded ancestor", role: "junior", orgID: "a", conflict: true},
		{name: "unrelated role with pre-existing conflict", role: "viewer", orgID: "a", conflict: false},
		{name: "unrelated tenant binding", role: "viewer", orgID: "", conflict: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, hit := rbac.BindingConflict(view, "t_1", "u1", tc.role, tc.orgID, tc.inherit)
			if hit != tc.conflict {
				t.Fatalf("BindingConflict(%s@%s inherit=%v) = %v, want %v", tc.role, tc.orgID, tc.inherit, hit, tc.conflict)
			}
		})
	}
}
