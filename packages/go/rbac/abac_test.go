package rbac_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/packages/go/rbac"
)

type abacStore struct {
	policies []rbac.Policy
	bindings []rbac.RoleBinding
	abac     []rbac.ABACPolicy
}

func (s *abacStore) LoadPolicies(context.Context, string) ([]rbac.Policy, error) {
	return s.policies, nil
}
func (s *abacStore) LoadRoleBindings(context.Context, string) ([]rbac.RoleBinding, error) {
	return s.bindings, nil
}
func (s *abacStore) LoadOrgPaths(context.Context, string) (map[string]string, error) {
	return map[string]string{}, nil
}
func (s *abacStore) LoadRoleHierarchy(context.Context, string) (*rbac.RoleHierarchy, error) {
	return rbac.NewRoleHierarchy(nil), nil
}
func (s *abacStore) LoadABACPolicies(context.Context, string) ([]rbac.ABACPolicy, error) {
	return s.abac, nil
}

func TestABACAllowsWhenRBACDenies(t *testing.T) {
	ctx := context.Background()
	enforcer := rbac.New(&abacStore{
		policies: []rbac.Policy{},
		abac: []rbac.ABACPolicy{{
			ID: "p1", TenantID: "t1", Effect: "allow", Resource: "/api/v1/orders/*", Action: "get",
			Conditions: map[string]any{"all": []any{
				map[string]any{"attr": "resource.owner_id", "op": "eq", "value": "${user.id}"},
				map[string]any{"attr": "user.department", "op": "eq", "value": "sales"},
			}},
			Priority: 10, Enabled: true,
		}},
	})
	allowed, err := enforcer.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/orders/42", "get",
		map[string]any{"resource": map[string]any{"owner_id": "u1"}, "user": map[string]any{"department": "sales"}})
	if err != nil || !allowed {
		t.Fatalf("allowed = %v, err = %v", allowed, err)
	}
	allowed, err = enforcer.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/orders/42", "get",
		map[string]any{"resource": map[string]any{"owner_id": "other"}, "user": map[string]any{"department": "sales"}})
	if err != nil || allowed {
		t.Fatalf("wrong owner should be denied: allowed = %v, err = %v", allowed, err)
	}
}

func TestABACDenyOverridesRBACAndAllow(t *testing.T) {
	ctx := context.Background()
	enforcer := rbac.New(&abacStore{
		policies: []rbac.Policy{{TenantID: "t1", Role: "viewer", Resource: "/api/v1/users/*", Action: "get"}},
		bindings: []rbac.RoleBinding{{TenantID: "t1", Subject: "u1", Role: "viewer"}},
		abac: []rbac.ABACPolicy{
			{ID: "allow", TenantID: "t1", Effect: "allow", Resource: "*", Action: "*", Enabled: true},
			{ID: "deny", TenantID: "t1", Effect: "deny", Resource: "/api/v1/users/*", Action: "get",
				Conditions: map[string]any{"attr": "user.risk", "op": "gte", "value": 0.8},
				Priority:   100, Enabled: true},
		},
	})
	allowed, err := enforcer.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/users/1", "get",
		map[string]any{"user": map[string]any{"risk": 0.9}})
	if err != nil || allowed {
		t.Fatalf("deny should override: allowed = %v, err = %v", allowed, err)
	}
	allowed, err = enforcer.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/users/1", "get",
		map[string]any{"user": map[string]any{"risk": 0.1}})
	if err != nil || !allowed {
		t.Fatalf("rbac allow should survive: allowed = %v, err = %v", allowed, err)
	}
}

func TestABACConditionOperators(t *testing.T) {
	cases := []struct {
		name    string
		cond    map[string]any
		attrs   map[string]any
		want    bool
		wantErr bool
	}{
		{"in", map[string]any{"attr": "user.team", "op": "in", "value": []any{"a", "b"}}, map[string]any{"user": map[string]any{"team": "b"}}, true, false},
		{"not_in", map[string]any{"attr": "user.team", "op": "not_in", "value": []any{"a", "b"}}, map[string]any{"user": map[string]any{"team": "c"}}, true, false},
		{"contains", map[string]any{"attr": "user.email", "op": "contains", "value": "@example.com"}, map[string]any{"user": map[string]any{"email": "a@example.com"}}, true, false},
		{"starts_with", map[string]any{"attr": "request.resource", "op": "starts_with", "value": "/api/"}, map[string]any{}, true, false},
		{"pr", map[string]any{"attr": "user.mfa", "op": "pr"}, map[string]any{"user": map[string]any{"mfa": true}}, true, false},
		{"not", map[string]any{"not": map[string]any{"attr": "user.suspended", "op": "eq", "value": true}}, map[string]any{"user": map[string]any{"suspended": false}}, true, false},
		{"any_nested", map[string]any{"all": []any{
			map[string]any{"attr": "user.level", "op": "gte", "value": 3},
			map[string]any{"any": []any{
				map[string]any{"attr": "env.emergency", "op": "eq", "value": true},
				map[string]any{"attr": "user.primary_org", "op": "eq", "value": "${user.home_org}"},
			}},
		}}, map[string]any{"user": map[string]any{"level": 4, "home_org": "org1", "primary_org": "org1"}, "env": map[string]any{}}, true, false},
		{"bad_op", map[string]any{"attr": "user.team", "op": "regex", "value": "a"}, map[string]any{"user": map[string]any{"team": "a"}}, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enforcer := rbac.New(&abacStore{abac: []rbac.ABACPolicy{{
				ID: "p", TenantID: "t1", Effect: "allow", Resource: "*", Action: "*",
				Conditions: tc.cond, Enabled: true,
			}}})
			attrs := tc.attrs
			if attrs == nil {
				attrs = map[string]any{}
			}
			allowed, err := enforcer.CheckWithAttributes(context.Background(), "t1", "u1", "", "/api/v1/x", "get", attrs)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if err == nil && allowed != tc.want {
				t.Fatalf("allowed = %v, want %v", allowed, tc.want)
			}
		})
	}
}

func TestABACActionAndResourceScope(t *testing.T) {
	ctx := context.Background()
	enforcer := rbac.New(&abacStore{abac: []rbac.ABACPolicy{{
		ID: "p", TenantID: "t1", Effect: "allow", Resource: "/api/v1/orders/:id", Action: "get", Enabled: true,
	}}})
	allowed, err := enforcer.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/orders/1", "get", nil)
	if err != nil || !allowed {
		t.Fatalf("matching route: allowed = %v, err = %v", allowed, err)
	}
	allowed, err = enforcer.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/orders/1", "post", nil)
	if err != nil || allowed {
		t.Fatalf("wrong action: allowed = %v, err = %v", allowed, err)
	}
	allowed, err = enforcer.CheckWithAttributes(ctx, "t2", "u1", "", "/api/v1/orders/1", "get", nil)
	if err != nil || allowed {
		t.Fatalf("cross tenant: allowed = %v, err = %v", allowed, err)
	}
}
