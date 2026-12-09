package rbac_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/rbac"
)

const (
	tOrgRoot    = "org_root"
	tOrgSales   = "org_sales"
	tOrgWest    = "org_west"
	tOrgHR      = "org_hr"
	tOrgRecruit = "org_recruit"
)

// newOrgStore 构造一棵组织树：
//
//	org_root
//	├── org_sales
//	│   └── org_west
//	└── org_hr
//	    └── org_recruit
func newOrgStore() *memStore {
	return &memStore{
		policies: map[string][]rbac.Policy{
			"t_1": {
				{Role: "admin", Resource: "/api/v1/*", Action: "*"},
				{Role: "manager", Resource: "/api/v1/orders", Action: "*"},
				{Role: "viewer", Resource: "/api/v1/orders", Action: "get"},
			},
		},
		bindings: map[string][]rbac.RoleBinding{
			"t_1": {
				{Subject: "u_tenant", Role: "admin"},
				{Subject: "u_sales", Role: "manager", OrgID: tOrgSales, Inherit: true},
				{Subject: "u_hr", Role: "manager", OrgID: tOrgHR, Inherit: false},
				{Subject: "u_guest", Role: "viewer", OrgID: tOrgSales, Inherit: false},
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
				{ID: "junior", Code: "junior", ParentID: "manager", ScopeType: domain.ScopeOrganization},
				{ID: "manager", Code: "manager", ScopeType: domain.ScopeOrganization},
			},
		},
	}
}

func checkOrg(t *testing.T, e *rbac.Enforcer, subject, org, resource, action string) bool {
	t.Helper()
	ok, err := e.CheckInOrg(context.Background(), "t_1", subject, org, resource, action)
	if err != nil {
		t.Fatalf("CheckInOrg(%s, %s) error: %v", subject, org, err)
	}
	return ok
}

func TestOrgBindingExactScope(t *testing.T) {
	e := rbac.New(newOrgStore())
	if !checkOrg(t, e, "u_sales", tOrgSales, "/api/v1/orders", "delete") {
		t.Fatal("binding on the scope org itself must grant access")
	}
	if !checkOrg(t, e, "u_hr", tOrgHR, "/api/v1/orders", "get") {
		t.Fatal("non-inherited binding still applies on its own org")
	}
}

func TestOrgBindingInheritsToDescendants(t *testing.T) {
	e := rbac.New(newOrgStore())
	if !checkOrg(t, e, "u_sales", tOrgWest, "/api/v1/orders", "delete") {
		t.Fatal("inherited binding should apply to descendant org")
	}
}

func TestOrgBindingWithoutInheritStaysLocal(t *testing.T) {
	e := rbac.New(newOrgStore())
	if checkOrg(t, e, "u_guest", tOrgWest, "/api/v1/orders", "get") {
		t.Fatal("non-inherited binding must not leak to descendant org")
	}
	if checkOrg(t, e, "u_hr", tOrgRecruit, "/api/v1/orders", "get") {
		t.Fatal("non-inherited binding must not leak to descendant org")
	}
}

func TestOrgBindingDoesNotCrossBranches(t *testing.T) {
	e := rbac.New(newOrgStore())
	if checkOrg(t, e, "u_sales", tOrgHR, "/api/v1/orders", "get") {
		t.Fatal("binding must not apply to a sibling branch")
	}
	if checkOrg(t, e, "u_sales", tOrgRoot, "/api/v1/orders", "get") {
		t.Fatal("binding must not apply upward to ancestor org")
	}
}

func TestTenantBindingAppliesToAllOrgs(t *testing.T) {
	e := rbac.New(newOrgStore())
	for _, org := range []string{"", tOrgSales, tOrgWest, tOrgHR} {
		if !checkOrg(t, e, "u_tenant", org, "/api/v1/users", "delete") {
			t.Fatalf("tenant-level binding should apply in org %q", org)
		}
	}
}

func TestRoleHierarchyInOrgScope(t *testing.T) {
	e := rbac.New(newOrgStore())
	// junior 在 org_sales 继承 manager，且绑定可下沉到 org_west。
	if !checkOrg(t, e, "u_child", tOrgWest, "/api/v1/orders", "delete") {
		t.Fatal("junior should inherit manager permissions through role hierarchy")
	}
}

func TestOrgBindingInvisibleInTenantScope(t *testing.T) {
	e := rbac.New(newOrgStore())
	ok, err := e.Check(context.Background(), "t_1", "u_sales", "/api/v1/orders", "get")
	if err != nil || ok {
		t.Fatalf("org-scoped binding must not grant tenant-wide access: %v, %v", ok, err)
	}
}

func TestRolesForSubjectInOrg(t *testing.T) {
	e := rbac.New(newOrgStore())
	roles, err := e.RolesForSubjectInOrg(context.Background(), "t_1", "u_sales", tOrgWest)
	if err != nil || len(roles) != 1 || roles[0] != "manager" {
		t.Fatalf("roles = %v, %v", roles, err)
	}
	roles, err = e.RolesForSubjectInOrg(context.Background(), "t_1", "u_sales", tOrgHR)
	if err != nil || len(roles) != 0 {
		t.Fatalf("roles in unrelated org = %v, %v", roles, err)
	}
}

// plainStore 只实现 PolicyStore，不提供组织路径与角色层级。
type plainStore struct {
	policies []rbac.Policy
	bindings []rbac.RoleBinding
}

func (s *plainStore) LoadPolicies(context.Context, string) ([]rbac.Policy, error) {
	return s.policies, nil
}
func (s *plainStore) LoadRoleBindings(context.Context, string) ([]rbac.RoleBinding, error) {
	return s.bindings, nil
}
func (s *plainStore) LoadOrgPaths(context.Context, string) (map[string]string, error) {
	return map[string]string{}, nil
}
func (s *plainStore) LoadRoleHierarchy(context.Context, string) (*rbac.RoleHierarchy, error) {
	return rbac.NewRoleHierarchy(nil), nil
}

func TestNoOrgTreeStoreFailsClosed(t *testing.T) {
	e := rbac.New(&plainStore{
		policies: []rbac.Policy{{Role: "manager", Resource: "/api/v1/orders", Action: "*"}},
		bindings: []rbac.RoleBinding{{Subject: "u1", Role: "manager", OrgID: tOrgSales, Inherit: true}},
	})
	if !checkOrg(t, e, "u1", tOrgSales, "/api/v1/orders", "get") {
		t.Fatal("exact org binding should still work")
	}
	if checkOrg(t, e, "u1", tOrgWest, "/api/v1/orders", "get") {
		t.Fatal("without org paths inheritance cannot be proven and must fail closed")
	}
}

func TestInvalidateReloadsOrgBindings(t *testing.T) {
	store := newOrgStore()
	e := rbac.New(store)
	if checkOrg(t, e, "u_guest", tOrgWest, "/api/v1/orders", "get") {
		t.Fatal("initially denied")
	}
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{Subject: "u_guest", Role: "viewer", OrgID: tOrgWest, Inherit: false})
	e.Invalidate("t_1")
	if !checkOrg(t, e, "u_guest", tOrgWest, "/api/v1/orders", "get") {
		t.Fatal("new org binding should take effect after invalidate")
	}
}

func TestRoleHierarchyCycleTerminates(t *testing.T) {
	store := newOrgStore()
	// junior <-> manager 环：Hierarchy 的遍历必须终止。
	store.hierarchy["t_1"][1].ParentID = "junior"
	e := rbac.New(store)
	if !checkOrg(t, e, "u_child", tOrgWest, "/api/v1/orders", "delete") {
		t.Fatal("cycle must not prevent permission resolution")
	}
}

type incompleteStore struct{}

func (s *incompleteStore) LoadPolicies(context.Context, string) ([]rbac.Policy, error) { return nil, nil }
func (s *incompleteStore) LoadRoleBindings(context.Context, string) ([]rbac.RoleBinding, error) {
	return nil, nil
}
func (s *incompleteStore) LoadOrgPaths(context.Context, string) (map[string]string, error) {
	return nil, nil
}

func TestNewRejectsStoreWithoutRoleHierarchy(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("missing role hierarchy capability must fail at construction")
		}
	}()
	rbac.New(&incompleteStore{})
}
