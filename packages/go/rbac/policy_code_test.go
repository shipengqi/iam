package rbac_test

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/rbac"
)

func TestPolicyFromPermissionUsesCodeAsResource(t *testing.T) {
	got := rbac.PolicyFromPermission("t1", "viewer", "user:read", "read")
	if got.Code != "user:read" || got.Resource != "user:read" || got.Action != "read" {
		t.Fatalf("policy = %+v", got)
	}
}

func TestConsoleAdminIsWildcardPolicy(t *testing.T) {
	got := rbac.PolicyFromPermission("t1", "admin", "console:admin", "*")
	if got.Resource != "*" || got.Action != "*" {
		t.Fatalf("wildcard policy = %+v", got)
	}
}
