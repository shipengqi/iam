package datascope

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// Data scope resolves permissions from the same validated graph as the
// enforcer: compatible ancestors grant, incompatible edges and cycles do not.
func TestRoleGrantsUsesSharedHierarchy(t *testing.T) {
	cases := []struct {
		name     string
		nodes    []rbac.RoleNode
		granting map[string]bool
		want     bool
	}{
		{
			name: "compatible ancestor grants",
			nodes: []rbac.RoleNode{
				{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeOrganization, OrgID: "a"},
				{ID: "2", Code: "parent", ScopeType: domain.ScopeOrganization},
			},
			granting: map[string]bool{"parent": true},
			want:     true,
		},
		{
			name: "incompatible edge grants nothing",
			nodes: []rbac.RoleNode{
				{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeOrganization, OrgID: "a"},
				{ID: "2", Code: "parent", ScopeType: domain.ScopeTenant},
			},
			granting: map[string]bool{"parent": true},
			want:     false,
		},
		{
			name: "cycle terminates",
			nodes: []rbac.RoleNode{
				{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeOrganization},
				{ID: "2", Code: "parent", ParentID: "1", ScopeType: domain.ScopeOrganization},
			},
			granting: map[string]bool{"unrelated": true},
			want:     false,
		},
		{
			name:     "direct role grants",
			nodes:    nil,
			granting: map[string]bool{"child": true},
			want:     true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := rbac.NewRoleHierarchy(tc.nodes)
			if got := roleGrants(domain.Role{Code: "child"}, h, tc.granting); got != tc.want {
				t.Fatalf("roleGrants = %v, want %v", got, tc.want)
			}
		})
	}
}
