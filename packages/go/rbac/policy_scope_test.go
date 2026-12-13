package rbac

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

func scopeView(nodes []RoleNode, policies []Policy, bindings []RoleBinding, paths map[string]string) PolicyView {
	return scopedView(nodes, policies, bindings, paths, nil)
}

func scopedView(nodes []RoleNode, policies []Policy, bindings []RoleBinding, paths map[string]string, exclusions []RoleExclusion) PolicyView {
	return PolicyView{
		Policies: policies, Bindings: bindings, OrgPaths: paths,
		RoleHierarchy: NewRoleHierarchy(nodes), Exclusions: exclusions,
	}
}

// scopeTree 是两分支组织树，用来证明 deny 与 SoD 只作用于命中的作用域：
//
//	root
//	├── a
//	│   └── a1
//	└── b
func scopeTree() map[string]string {
	return map[string]string{"root": "/root", "a": "/root/a", "a1": "/root/a/a1", "b": "/root/b"}
}

func TestScopeForPolicyUsesSharedHierarchy(t *testing.T) {
	cases := []struct {
		name     string
		nodes    []RoleNode
		policy   Policy
		wantWide bool
	}{
		{
			name: "compatible ancestor grants",
			nodes: []RoleNode{
				{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeTenant},
				{ID: "2", Code: "parent", ScopeType: domain.ScopeTenant},
			},
			policy:   Policy{Role: "parent", Resource: "user:read", Action: "read", Effect: "allow"},
			wantWide: true,
		},
		{
			name: "incompatible edge grants nothing",
			nodes: []RoleNode{
				{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeOrganization},
				{ID: "2", Code: "parent", ScopeType: domain.ScopeTenant},
			},
			policy:   Policy{Role: "parent", Resource: "user:read", Action: "read", Effect: "allow"},
			wantWide: false,
		},
		{
			name:     "cycle terminates",
			nodes:    []RoleNode{{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeTenant}, {ID: "2", Code: "parent", ParentID: "1", ScopeType: domain.ScopeTenant}},
			policy:   Policy{Role: "unrelated", Resource: "user:read", Action: "read", Effect: "allow"},
			wantWide: false,
		},
		{
			name:     "direct role grants",
			nodes:    []RoleNode{{ID: "1", Code: "child", ScopeType: domain.ScopeTenant}},
			policy:   Policy{Role: "child", Resource: "user:read", Action: "read", Effect: "allow"},
			wantWide: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			view := scopeView(tc.nodes, []Policy{tc.policy}, []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "child"}}, nil)
			got := ScopeForPolicy(view, "t1", "u1", "user:read", "read")
			if got.TenantWide != tc.wantWide {
				t.Fatalf("TenantWide = %v, want %v", got.TenantWide, tc.wantWide)
			}
		})
	}
}

func TestScopeForPolicyDenyOverridesAllow(t *testing.T) {
	nodes := []RoleNode{{ID: "1", Code: "manager", ScopeType: domain.ScopeTenant}}
	policies := []Policy{
		{Role: "manager", Resource: "user:read", Action: "read", Effect: "allow"},
		{Role: "manager", Resource: "user:read", Action: "read", Effect: "deny"},
	}
	bindings := []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "manager"}}
	got := ScopeForPolicy(scopeView(nodes, policies, bindings, nil), "t1", "u1", "user:read", "read")
	if !got.Empty() || got.TenantWide {
		t.Fatalf("deny must remove the whole grant, got %+v", got)
	}
}

func TestScopeForPolicyUsesPermissionCodeCoordinate(t *testing.T) {
	nodes := []RoleNode{{ID: "1", Code: "manager", ScopeType: domain.ScopeTenant}}
	policies := []Policy{PolicyFromPermission("t1", "manager", "user:read", "read", "allow")}
	bindings := []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "manager"}}
	view := scopeView(nodes, policies, bindings, nil)

	if got := ScopeForPolicy(view, "t1", "u1", "user:read", "read"); !got.TenantWide {
		t.Fatal("declared permission code coordinate must be recognized")
	}
	// An HTTP route template is transport, never the policy object.
	if got := ScopeForPolicy(view, "t1", "u1", "/api/v1/users", "read"); !got.Empty() {
		t.Fatalf("route template must not match a code coordinate: %+v", got)
	}
}

func TestScopeForPolicyOrganizationInherit(t *testing.T) {
	nodes := []RoleNode{{ID: "1", Code: "orgmanager", ScopeType: domain.ScopeOrganization}}
	policies := []Policy{PolicyFromPermission("t1", "orgmanager", "org:read", "read", "allow")}
	bindings := []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "orgmanager", OrgID: "a", Inherit: true}}
	paths := map[string]string{"a": "/a", "a1": "/a/a1", "b": "/b"}
	got := ScopeForPolicy(scopeView(nodes, policies, bindings, paths), "t1", "u1", "org:read", "read")
	if got.TenantWide || !got.Allows("a") || !got.Allows("a1") || got.Allows("b") {
		t.Fatalf("inherited scope = %+v", got)
	}
	if !got.Covers("a1", true) {
		t.Fatal("inherited scope must cover the proven subtree")
	}
}

// TestScopeForPolicyDenyIsScopedToItsOrganization 固定 CORE-09 的主症状：
// deny 角色只绑定在 b，不能把 a 上已经成立的授权一起抹掉；在 b 本身仍然拒绝。
func TestScopeForPolicyDenyIsScopedToItsOrganization(t *testing.T) {
	nodes := []RoleNode{
		{ID: "1", Code: "reader", ScopeType: domain.ScopeOrganization},
		{ID: "2", Code: "blocked", ScopeType: domain.ScopeOrganization},
	}
	policies := []Policy{
		PolicyFromPermission("t1", "reader", "user:read", "read", "allow"),
		PolicyFromPermission("t1", "blocked", "user:read", "read", "deny"),
	}
	bindings := []RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "reader", OrgID: "a"},
		{TenantID: "t1", Subject: "u1", Role: "blocked", OrgID: "b"},
	}
	got := ScopeForPolicy(scopedView(nodes, policies, bindings, scopeTree(), nil), "t1", "u1", "user:read", "read")
	if got.TenantWide {
		t.Fatalf("org bindings must not produce a tenant-wide scope: %+v", got)
	}
	if !got.Allows("a") {
		t.Fatalf("deny bound to another organization removed this grant: %+v", got)
	}
	if got.Allows("b") {
		t.Fatalf("deny must apply in the organization it is bound to: %+v", got)
	}
}

// TestScopeForPolicyInheritedDenyBlocksItsOwnScope 证明 deny 也经角色继承生效，
// 但仍然只作用于该角色实际生效的作用域。
func TestScopeForPolicyInheritedDenyBlocksItsOwnScope(t *testing.T) {
	nodes := []RoleNode{
		{ID: "1", Code: "junior", ParentID: "2", ScopeType: domain.ScopeOrganization},
		{ID: "2", Code: "manager", ScopeType: domain.ScopeOrganization},
		{ID: "3", Code: "reader", ScopeType: domain.ScopeOrganization},
	}
	policies := []Policy{
		PolicyFromPermission("t1", "reader", "user:read", "read", "allow"),
		PolicyFromPermission("t1", "manager", "user:read", "read", "deny"),
	}
	bindings := []RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "reader", OrgID: "a"},
		{TenantID: "t1", Subject: "u1", Role: "junior", OrgID: "b"},
	}
	got := ScopeForPolicy(scopedView(nodes, policies, bindings, scopeTree(), nil), "t1", "u1", "user:read", "read")
	if !got.Allows("a") {
		t.Fatalf("inherited deny in b removed the grant in a: %+v", got)
	}
	if got.Allows("b") {
		t.Fatalf("junior inherits manager, so b must be denied: %+v", got)
	}
}

// TestScopeForPolicyDenyStopsAtTheDeniedSubtree 覆盖继承绑定下的局部 deny：
// 父组织仍可用，被拒绝的子组织不可用，因此父组织的整棵子树不能被整体覆盖。
func TestScopeForPolicyDenyStopsAtTheDeniedSubtree(t *testing.T) {
	nodes := []RoleNode{
		{ID: "1", Code: "reader", ScopeType: domain.ScopeOrganization},
		{ID: "2", Code: "blocked", ScopeType: domain.ScopeOrganization},
	}
	policies := []Policy{
		PolicyFromPermission("t1", "reader", "user:read", "read", "allow"),
		PolicyFromPermission("t1", "blocked", "user:read", "read", "deny"),
	}
	bindings := []RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "reader", OrgID: "a", Inherit: true},
		{TenantID: "t1", Subject: "u1", Role: "blocked", OrgID: "a1"},
	}
	got := ScopeForPolicy(scopedView(nodes, policies, bindings, scopeTree(), nil), "t1", "u1", "user:read", "read")
	if !got.Allows("a") || got.Allows("a1") {
		t.Fatalf("deny must stop at the subtree it is bound to: %+v", got)
	}
	if got.Covers("a", true) {
		t.Fatalf("a partially denied subtree cannot be covered as a whole: %+v", got)
	}
}

// TestScopeForPolicySoDBoundedToItsOrganization 证明互斥角色只在命中的作用域
// 拒绝。manager 从 root 向下继承到每个组织，auditor 只绑在 b：只有 b 同时持有
// 互斥对，因此 b 失效而 root/a/a1 仍然可用，与 CheckInOrg 的结论一致。
func TestScopeForPolicySoDBoundedToItsOrganization(t *testing.T) {
	nodes := []RoleNode{
		{ID: "1", Code: "manager", ScopeType: domain.ScopeOrganization},
		{ID: "2", Code: "auditor", ScopeType: domain.ScopeOrganization},
	}
	policies := []Policy{
		PolicyFromPermission("t1", "manager", "user:read", "read", "allow"),
		PolicyFromPermission("t1", "auditor", "user:read", "read", "allow"),
	}
	bindings := []RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "manager", OrgID: "root", Inherit: true},
		{TenantID: "t1", Subject: "u1", Role: "auditor", OrgID: "b"},
	}
	exclusions := []RoleExclusion{{TenantID: "t1", RoleA: "auditor", RoleB: "manager"}}
	got := ScopeForPolicy(scopedView(nodes, policies, bindings, scopeTree(), exclusions), "t1", "u1", "user:read", "read")
	for _, orgID := range []string{"root", "a", "a1"} {
		if !got.Allows(orgID) {
			t.Fatalf("SoD in b must not remove the grant in %s: %+v", orgID, got)
		}
	}
	if got.Allows("b") {
		t.Fatalf("a scope that holds both exclusive roles grants nothing: %+v", got)
	}
}

// TestScopeForPolicyTenantWideDemotedByOrgScopedDeny 覆盖最粗粒度作用域：
// 租户级角色成立、但某个组织被 deny 时，TenantWide 无法表达「除该组织外」，
// 必须降级为显式组织集合，否则 Allows 会与 CheckInOrg 给出相反答案。
func TestScopeForPolicyTenantWideDemotedByOrgScopedDeny(t *testing.T) {
	nodes := []RoleNode{
		{ID: "1", Code: "admin", ScopeType: domain.ScopeTenant},
		{ID: "2", Code: "blocked", ScopeType: domain.ScopeOrganization},
	}
	policies := []Policy{
		PolicyFromPermission("t1", "admin", "user:read", "read", "allow"),
		PolicyFromPermission("t1", "blocked", "user:read", "read", "deny"),
	}
	bindings := []RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "admin"},
		{TenantID: "t1", Subject: "u1", Role: "blocked", OrgID: "b"},
	}
	got := ScopeForPolicy(scopedView(nodes, policies, bindings, scopeTree(), nil), "t1", "u1", "user:read", "read")
	if got.TenantWide {
		t.Fatalf("tenant-wide scope cannot coexist with an organization-level deny: %+v", got)
	}
	for _, orgID := range []string{"root", "a", "a1"} {
		if !got.Allows(orgID) {
			t.Fatalf("org %s must stay granted: %+v", orgID, got)
		}
	}
	if got.Allows("b") {
		t.Fatalf("the denied organization must stay denied: %+v", got)
	}
}

// TestScopeForPolicyTenantDenyRemovesEveryScope 是反向边界：deny 角色本身绑在
// 租户级时，它作用于每个作用域，整个范围必须为空。
func TestScopeForPolicyTenantDenyRemovesEveryScope(t *testing.T) {
	nodes := []RoleNode{
		{ID: "1", Code: "admin", ScopeType: domain.ScopeTenant},
		{ID: "2", Code: "blocked", ScopeType: domain.ScopeTenant},
	}
	policies := []Policy{
		PolicyFromPermission("t1", "admin", "user:read", "read", "allow"),
		PolicyFromPermission("t1", "blocked", "user:read", "read", "deny"),
	}
	bindings := []RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "admin"},
		{TenantID: "t1", Subject: "u1", Role: "blocked"},
	}
	got := ScopeForPolicy(scopedView(nodes, policies, bindings, scopeTree(), nil), "t1", "u1", "user:read", "read")
	if !got.Empty() || got.TenantWide {
		t.Fatalf("tenant-level deny must empty the scope, got %+v", got)
	}
}

// TestScopeForPolicyMissingPathKeepsOwnOrgOnly 固定缺物化路径时的口径：
// 绑定组织本身仍可用（与 CheckInOrg 的精确匹配一致），但无法证明继承。
func TestScopeForPolicyMissingPathKeepsOwnOrgOnly(t *testing.T) {
	nodes := []RoleNode{{ID: "1", Code: "reader", ScopeType: domain.ScopeOrganization}}
	policies := []Policy{PolicyFromPermission("t1", "reader", "user:read", "read", "allow")}
	bindings := []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "reader", OrgID: "x", Inherit: true}}
	paths := map[string]string{"a": "/a", "a1": "/a/a1"}
	got := ScopeForPolicy(scopedView(nodes, policies, bindings, paths, nil), "t1", "u1", "user:read", "read")
	if !got.Allows("x") {
		t.Fatalf("an exact organization binding must stay usable without a path: %+v", got)
	}
	if got.Allows("a") || got.Covers("x", true) {
		t.Fatalf("inheritance without a materialized path must fail closed: %+v", got)
	}
}
