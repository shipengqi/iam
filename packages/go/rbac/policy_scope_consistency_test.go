package rbac_test

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// scopeStore 让判定面（Enforcer.CheckInOrg）与数据范围（ScopeForPolicy）读
// 同一份策略数据。两个入口必须给出同一个答案，否则「判定允许但范围为空」会
// 变成看不到数据，「判定拒绝但范围展开」会变成越权读取。
//
//	root
//	├── sales
//	│   └── west
//	└── hr
//	    └── recruit
func scopeStore() *memStore {
	return &memStore{
		policies: map[string][]rbac.Policy{
			"t_1": {
				rbac.PolicyFromPermission("t_1", "admin", "user:read", "read", "allow"),
				rbac.PolicyFromPermission("t_1", "manager", "user:read", "read", "allow"),
				rbac.PolicyFromPermission("t_1", "auditor", "user:read", "read", "allow"),
				rbac.PolicyFromPermission("t_1", "blocked", "user:read", "read", "deny"),
			},
		},
		bindings: map[string][]rbac.RoleBinding{
			"t_1": {
				{Subject: "u_sales", Role: "manager", OrgID: tOrgSales, Inherit: true},
				{Subject: "u_hr", Role: "manager", OrgID: tOrgHR},
				// manager 从 root 继承到每个组织，auditor 只在 west：
				// 只有 west 同时持有互斥对。
				{Subject: "u_conflict", Role: "manager", OrgID: tOrgRoot, Inherit: true},
				{Subject: "u_conflict", Role: "auditor", OrgID: tOrgWest},
				// deny 只绑在 west，不能抹掉 sales 上的授权。
				{Subject: "u_denied", Role: "manager", OrgID: tOrgSales, Inherit: true},
				{Subject: "u_denied", Role: "blocked", OrgID: tOrgWest},
				// 租户级角色 + 组织级 deny：TenantWide 必须降级。
				{Subject: "u_tenant", Role: "admin"},
				{Subject: "u_tenant", Role: "blocked", OrgID: tOrgHR},
				// 组织角色经继承祖先拿到 allow。
				{Subject: "u_child", Role: "junior", OrgID: tOrgSales, Inherit: true},
			},
		},
		orgPaths: map[string]map[string]string{
			"t_1": {
				tOrgRoot:    "/org_root",
				tOrgSales:   "/org_root/org_sales",
				tOrgWest:    "/org_root/org_sales/org_west",
				tOrgHR:      "/org_root/org_hr",
				tOrgRecruit: "/org_root/org_hr/org_recruit",
			},
		},
		hierarchy: map[string][]rbac.RoleNode{
			"t_1": {
				{ID: "admin", Code: "admin", ScopeType: domain.ScopeTenant},
				{ID: "manager", Code: "manager", ScopeType: domain.ScopeOrganization},
				{ID: "junior", Code: "junior", ParentID: "manager", ScopeType: domain.ScopeOrganization},
				{ID: "auditor", Code: "auditor", ScopeType: domain.ScopeOrganization},
				{ID: "blocked", Code: "blocked", ScopeType: domain.ScopeOrganization},
			},
		},
		exclusions: map[string][]rbac.RoleExclusion{
			"t_1": {{TenantID: "t_1", RoleA: "auditor", RoleB: "manager"}},
		},
	}
}

// TestScopeForPolicyMatchesCheckInOrg 是 CORE-09 的验收条件：数据范围的每个
// 组织都必须与判定面对同一坐标的结论一致。空串不是组织，它由 TenantWide
// 单独表达，因此不进入逐组织比对。
func TestScopeForPolicyMatchesCheckInOrg(t *testing.T) {
	store := scopeStore()
	enforcer := rbac.New(store)
	view := rbac.PolicyView{
		Policies:      store.policies["t_1"],
		Bindings:      store.bindings["t_1"],
		OrgPaths:      store.orgPaths["t_1"],
		RoleHierarchy: rbac.NewRoleHierarchy(store.hierarchy["t_1"]),
		Exclusions:    store.exclusions["t_1"],
	}
	orgs := []string{tOrgRoot, tOrgSales, tOrgWest, tOrgHR, tOrgRecruit}
	subjects := []string{"u_sales", "u_hr", "u_conflict", "u_denied", "u_tenant", "u_child", "u_none"}
	for _, subject := range subjects {
		scope := rbac.ScopeForPolicy(view, "t_1", subject, "user:read", "read")
		for _, orgID := range orgs {
			want := checkOrg(t, enforcer, subject, orgID, "user:read", "read")
			if got := scope.Allows(orgID); got != want {
				t.Fatalf("%s in %s: scope=%v judgement=%v (scope=%+v)", subject, orgID, got, want, scope)
			}
		}
	}
}

// TestScopeForPolicyTenantWideStaysCoarse 固定未受 deny/SoD 影响时的租户口径：
// 租户级角色仍然产出 TenantWide，而不是退化成逐组织枚举。
func TestScopeForPolicyTenantWideStaysCoarse(t *testing.T) {
	store := scopeStore()
	store.bindings["t_1"] = append(store.bindings["t_1"], rbac.RoleBinding{Subject: "u_tenant_only", Role: "admin"})
	view := rbac.PolicyView{
		Policies:      store.policies["t_1"],
		Bindings:      store.bindings["t_1"],
		OrgPaths:      store.orgPaths["t_1"],
		RoleHierarchy: rbac.NewRoleHierarchy(store.hierarchy["t_1"]),
		Exclusions:    store.exclusions["t_1"],
	}
	scope := rbac.ScopeForPolicy(view, "t_1", "u_tenant_only", "user:read", "read")
	if !scope.TenantWide || len(scope.Orgs) != 0 {
		t.Fatalf("tenant role must yield TenantWide without enumerating orgs: %+v", scope)
	}
}
