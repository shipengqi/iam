package auth_test

import (
	"context"
	"testing"

	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
)

// TestContextCheckerReadsDecision 单跳合并后 checker 只读 middleware 注入的判定，
// 参数一致时返回结果；参数不一致或缺判定必须 fail-closed。
func TestContextCheckerReadsDecision(t *testing.T) {
	c := adminauth.NewContextChecker()
	decision := adminauth.Decision{
		Allowed: true, TenantID: "t1", Subject: "u1",
		OrgID: "org1", Resource: "/api/v1/orgs/:id", Action: "get",
	}
	ctx := adminauth.WithDecision(context.Background(), decision)
	allowed, err := c.CheckWithAttributes(ctx, "t1", "u1", "org1", "/api/v1/orgs/:id", "GET", nil)
	if err != nil || !allowed {
		t.Fatalf("decision match = %v / %v, want true / nil", allowed, err)
	}

	for _, tc := range []struct {
		name                                   string
		tenant, subject, org, resource, action string
	}{
		{"tenant", "t_other", "u1", "org1", "/api/v1/orgs/:id", "GET"},
		{"subject", "t1", "u_other", "org1", "/api/v1/orgs/:id", "GET"},
		{"org", "t1", "u1", "org_other", "/api/v1/orgs/:id", "GET"},
		{"resource", "t1", "u1", "org1", "/api/v1/users/:id", "GET"},
		{"action", "t1", "u1", "org1", "/api/v1/orgs/:id", "DELETE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allowed, err := c.CheckWithAttributes(ctx, tc.tenant, tc.subject, tc.org, tc.resource, tc.action, nil)
			if err == nil || allowed {
				t.Fatalf("mismatched decision must fail closed, got %v / %v", allowed, err)
			}
		})
	}
}

func TestContextCheckerFailsClosedWithoutDecision(t *testing.T) {
	c := adminauth.NewContextChecker()
	allowed, err := c.CheckWithAttributes(context.Background(), "t1", "u1", "", "/r", "get", nil)
	if err == nil || allowed {
		t.Fatalf("missing decision must fail closed, got %v / %v", allowed, err)
	}
}
