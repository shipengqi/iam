package rbac_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/packages/go/rbac"
)

type memStore struct {
	policies  map[string][]rbac.Policy
	bindings  map[string][]rbac.RoleBinding
	orgPaths  map[string]map[string]string // tenant -> orgID -> materialized path
	hierarchy map[string]map[string]string // tenant -> child role -> parent role
}

func (s *memStore) LoadPolicies(ctx context.Context, tenantID string) ([]rbac.Policy, error) {
	return s.policies[tenantID], nil
}
func (s *memStore) LoadRoleBindings(ctx context.Context, tenantID string) ([]rbac.RoleBinding, error) {
	return s.bindings[tenantID], nil
}
func (s *memStore) LoadOrgPaths(ctx context.Context, tenantID string) (map[string]string, error) {
	return s.orgPaths[tenantID], nil
}
func (s *memStore) LoadRoleHierarchy(ctx context.Context, tenantID string) (map[string]string, error) {
	return s.hierarchy[tenantID], nil
}

func newStore() *memStore {
	return &memStore{
		policies: map[string][]rbac.Policy{
			"t_1": {
				{TenantID: "t_1", Role: "admin", Resource: "/api/v1/*", Action: "*"},
				{TenantID: "t_1", Role: "viewer", Resource: "/api/v1/users", Action: "get"},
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

func TestCheckAdminAllAccess(t *testing.T) {
	e := rbac.New(newStore())
	ctx := context.Background()

	ok, err := e.Check(ctx, "t_1", "u1", "/api/v1/users", "delete")
	if err != nil || !ok {
		t.Fatalf("admin should have all access: %v, %v", ok, err)
	}
}

func TestCheckViewerLimited(t *testing.T) {
	e := rbac.New(newStore())
	ctx := context.Background()

	ok, _ := e.Check(ctx, "t_1", "u2", "/api/v1/users", "get")
	if !ok {
		t.Fatal("viewer should get users")
	}
	ok, _ = e.Check(ctx, "t_1", "u2", "/api/v1/users", "delete")
	if ok {
		t.Fatal("viewer should not delete users")
	}
}

func TestTenantIsolation(t *testing.T) {
	e := rbac.New(newStore())
	ctx := context.Background()

	// t_2 没有策略，u1 不应有权限
	ok, _ := e.Check(ctx, "t_2", "u1", "/api/v1/users", "get")
	if ok {
		t.Fatal("cross-tenant access should be denied")
	}
}

func TestUnknownUserDenied(t *testing.T) {
	e := rbac.New(newStore())
	ok, _ := e.Check(context.Background(), "t_1", "u3", "/api/v1/users", "get")
	if ok {
		t.Fatal("unknown user should be denied")
	}
}

func TestInvalidateReloadsPolicies(t *testing.T) {
	store := newStore()
	e := rbac.New(store)
	ctx := context.Background()

	ok, _ := e.Check(ctx, "t_1", "u2", "/api/v1/users", "delete")
	if ok {
		t.Fatal("initially denied")
	}
	// 策略变更
	store.policies["t_1"] = append(store.policies["t_1"],
		rbac.Policy{TenantID: "t_1", Role: "viewer", Resource: "/api/v1/users", Action: "delete"})
	e.Invalidate("t_1")
	ok, _ = e.Check(ctx, "t_1", "u2", "/api/v1/users", "delete")
	if !ok {
		t.Fatal("after invalidate should allow")
	}
}

func TestRolesForSubject(t *testing.T) {
	e := rbac.New(newStore())
	roles, err := e.RolesForSubject(context.Background(), "t_1", "u1")
	if err != nil || len(roles) != 1 || roles[0] != "admin" {
		t.Fatalf("roles = %v, %v", roles, err)
	}
}

func TestCheckValidation(t *testing.T) {
	e := rbac.New(newStore())
	if _, err := e.Check(context.Background(), "", "u1", "/api/v1/users", "get"); err == nil {
		t.Fatal("empty tenant should fail")
	}
}
