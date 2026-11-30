package rbac

import (
	"github.com/iam-platform/iam/packages/go/domain"
	"testing"
)

func TestB2ScopeAndCatalogPairs(t *testing.T) {
	paths := map[string]string{"A": "/A", "A1": "/A/A1", "A10": "/A10", "B": "/B"}
	a := Scope{TenantID: "t", Type: domain.ScopeOrganization, OrgID: "A"}
	if a.Allows("t", "", paths) || a.Allows("other", "A", paths) || a.Allows("t", "A1", paths) {
		t.Fatal("exact scope widened")
	}
	a.Inherit = true
	if !a.Allows("t", "A1", paths) || a.Allows("t", "A10", paths) || a.Allows("t", "B", paths) {
		t.Fatal("subtree matching widened")
	}
	if (Scope{}).Allows("t", "A", paths) {
		t.Fatal("empty scope allowed")
	}
	entries := []domain.RoleDelegation{{TenantID: "t", RoleID: "approve", ScopeType: domain.ScopeOrganization, OrgID: "A"}, {TenantID: "t", RoleID: "pay", ScopeType: domain.ScopeOrganization, OrgID: "B", Inherit: true}}
	target := Scope{TenantID: "t", Type: domain.ScopeOrganization, OrgID: "B"}
	for _, entry := range entries {
		if DelegationAllows(entry, "approve", target, paths) {
			t.Fatal("cross-combined catalog role and scope")
		}
	}
	target.OrgID = "A"
	target.Inherit = true
	if DelegationAllows(entries[0], "approve", target, paths) {
		t.Fatal("catalog widened full inheritance")
	}
	target.Inherit = false
	if !DelegationAllows(entries[0], "approve", target, paths) {
		t.Fatal("valid catalog pair rejected")
	}
	if a.Contains(Scope{TenantID: "t", Type: domain.ScopeTenant}, paths) {
		t.Fatal("organization catalog upgraded to tenant")
	}
	permissions := []ScopedPermission{{Resource: "/users/:id", Action: "get", Scope: a}, {Resource: "/users/:id", Action: "delete", Scope: Scope{TenantID: "t", Type: domain.ScopeOrganization, OrgID: "B"}}}
	for _, permission := range permissions {
		if permission.Allows("/users/u", "get", "t", "B", paths) {
			t.Fatal("action borrowed another grant's scope")
		}
	}
}
