package rbac_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/packages/go/rbac"
)

func TestPolicyFromPermissionUsesCodeAsResource(t *testing.T) {
	got := rbac.PolicyFromPermission("t1", "viewer", "user:read", "read", "allow")
	if got.Code != "user:read" || got.Resource != "user:read" || got.Action != "read" || got.Effect != "allow" {
		t.Fatalf("policy = %+v", got)
	}
}

func TestConsoleAdminIsWildcardPolicy(t *testing.T) {
	got := rbac.PolicyFromPermission("t1", "admin", "console:admin", "*", "allow")
	if got.Resource != "*" || got.Action != "*" {
		t.Fatalf("wildcard policy = %+v", got)
	}
}

func TestValidateEffectRejectsUnknownValue(t *testing.T) {
	if got, err := rbac.ValidateEffect("DENY"); err != nil || got != "deny" {
		t.Fatalf("ValidateEffect(DENY) = %q, %v", got, err)
	}
	if got, err := rbac.ValidateEffect(""); err != nil || got != "allow" {
		t.Fatalf("ValidateEffect(empty) = %q, %v", got, err)
	}
	if _, err := rbac.ValidateEffect("reject"); err == nil {
		t.Fatal("unknown effect must be rejected on the write path")
	}
}

func TestExplicitDenyOverridesAllow(t *testing.T) {
	store := newStore()
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u1", Role: "banned"})
	store.policies["t_1"] = append(store.policies["t_1"],
		rbac.Policy{TenantID: "t_1", Role: "banned", Resource: "/api/v1/users", Action: "delete", Effect: "deny"})
	e := rbac.New(store)

	ok, err := e.Check(context.Background(), "t_1", "u1", "/api/v1/users", "delete")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if ok {
		t.Fatal("explicit deny must override wildcard allow")
	}
	ok, err = e.Check(context.Background(), "t_1", "u1", "/api/v1/users", "get")
	if err != nil || !ok {
		t.Fatalf("unaffected action should still be allowed: %v, %v", ok, err)
	}
}

func TestRoleExclusionDeniesDirectAndInheritedRoles(t *testing.T) {
	store := newStore()
	store.exclusions = map[string][]rbac.RoleExclusion{
		"t_1": {
			{TenantID: "t_1", RoleA: "admin", RoleB: "auditor"},
			{TenantID: "t_1", RoleA: "auditor", RoleB: "viewer"},
		},
	}
	store.bindings["t_1"] = append(store.bindings["t_1"],
		rbac.RoleBinding{TenantID: "t_1", Subject: "u1", Role: "auditor"},
		rbac.RoleBinding{TenantID: "t_1", Subject: "u2", Role: "junior"})
	store.hierarchy = map[string][]rbac.RoleNode{
		"t_1": {
			{ID: "1", Code: "junior", ParentID: "2", ScopeType: "tenant"},
			{ID: "2", Code: "auditor", ScopeType: "tenant"},
		},
	}
	e := rbac.New(store)

	for _, subject := range []string{"u1", "u2"} {
		ok, err := e.Check(context.Background(), "t_1", subject, "/api/v1/users", "get")
		if err != nil {
			t.Fatalf("Check(%s): %v", subject, err)
		}
		if ok {
			t.Fatalf("%s holds mutually exclusive roles and must be denied", subject)
		}
	}
}
