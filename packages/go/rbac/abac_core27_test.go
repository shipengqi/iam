package rbac_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/rbac"
)

// CORE-27 回归：CheckInOrg/Evaluate 必须把 action 归一小写后再交给 Casbin，
// 避免 HTTP method 大小写差异导致策略不命中。
func TestCheckInOrgNormalizesActionCase(t *testing.T) {
	e := rbac.New(newStore())
	ctx := context.Background()
	ok, err := e.CheckInOrg(ctx, "t_1", "u2", "", "/api/v1/users", "GET")
	if err != nil || !ok {
		t.Fatalf("CheckInOrg(GET) = %v, %v; want true", ok, err)
	}
	ok, err = e.CheckInOrg(ctx, "t_1", "u2", "", "/api/v1/users", "DELETE")
	if err != nil || ok {
		t.Fatalf("CheckInOrg(DELETE) = %v, %v; want false", ok, err)
	}
	decision, err := e.Evaluate(ctx, "t_1", "u2", "", "/api/v1/users", "GET", nil)
	if err != nil || !decision.Allowed {
		t.Fatalf("Evaluate(GET) = %+v, %v; want allowed", decision, err)
	}
}

// CORE-27 回归：非法 ABAC 条件树在快照加载时就被拒绝（fail-closed），
// 而不是每次判定重复 Marshal/Unmarshal 后才报错。
func TestABACInvalidConditionFailsSnapshotLoad(t *testing.T) {
	ctx := context.Background()
	invalid := rbac.ABACPolicy{
		ID: "bad", TenantID: "t1", Effect: "allow", Resource: "*", Action: "*",
		Conditions: map[string]any{"attr": "user.team", "op": "regex", "value": "a"},
		Enabled:    true,
	}
	e := rbac.New(&abacStore{abac: []rbac.ABACPolicy{invalid}})
	err := e.EnsureLoaded(ctx, "t1")
	if err == nil || !strings.Contains(err.Error(), "invalid ABAC conditions") {
		t.Fatalf("EnsureLoaded error = %v, want invalid ABAC conditions", err)
	}
	if _, err := e.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/x", "get", nil); err == nil {
		t.Fatal("CheckWithAttributes must fail closed on invalid snapshot")
	}

	disabled := invalid
	disabled.ID = "disabled"
	disabled.Enabled = false
	if err := rbac.New(&abacStore{abac: []rbac.ABACPolicy{disabled}}).EnsureLoaded(ctx, "t1"); err != nil {
		t.Fatalf("disabled policy must not break snapshot load: %v", err)
	}
}

// CORE-27 回归：contains 与 pr 必须接受 Go 调用方传入的 []string 属性。
func TestABACContainsAndPresenceAcceptStringSlice(t *testing.T) {
	ctx := context.Background()
	contains := rbac.New(&abacStore{abac: []rbac.ABACPolicy{{
		ID: "contains", TenantID: "t1", Effect: "allow", Resource: "*", Action: "*",
		Conditions: map[string]any{"attr": "user.roles", "op": "contains", "value": "admin"},
		Enabled:    true,
	}}})
	allowed, err := contains.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/x", "get",
		map[string]any{"user": map[string]any{"roles": []string{"admin", "ops"}}})
	if err != nil || !allowed {
		t.Fatalf("contains []string = %v, %v; want true", allowed, err)
	}

	present := rbac.New(&abacStore{abac: []rbac.ABACPolicy{{
		ID: "pr", TenantID: "t1", Effect: "allow", Resource: "*", Action: "*",
		Conditions: map[string]any{"attr": "user.roles", "op": "pr"},
		Enabled:    true,
	}}})
	allowed, err = present.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/x", "get",
		map[string]any{"user": map[string]any{"roles": []string{}}})
	if err != nil || allowed {
		t.Fatalf("pr on empty []string = %v, %v; want false", allowed, err)
	}
	allowed, err = present.CheckWithAttributes(ctx, "t1", "u1", "", "/api/v1/x", "get",
		map[string]any{"user": map[string]any{"roles": []string{"ops"}}})
	if err != nil || !allowed {
		t.Fatalf("pr on non-empty []string = %v, %v; want true", allowed, err)
	}
}
