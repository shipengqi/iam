package rbac

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

func scopeView(nodes []RoleNode, policies []Policy, bindings []RoleBinding, paths map[string]string) PolicyView {
	return PolicyView{
		Policies: policies, Bindings: bindings, OrgPaths: paths,
		RoleHierarchy: NewRoleHierarchy(nodes),
	}
}

func TestScopeForPolicyUsesSharedHierarchy(t *testing.T) {
	cases := []struct {
		name     string
		nodes    []RoleNode
		policy   Policy
		wantWide bool
	}{
		{
			name: "compatible ancestor grants",
			nodes: []RoleNode{
				{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeTenant},
				{ID: "2", Code: "parent", ScopeType: domain.ScopeTenant},
			},
			policy:   Policy{Role: "parent", Resource: "user:read", Action: "read", Effect: "allow"},
			wantWide: true,
		},
		{
			name: "incompatible edge grants nothing",
			nodes: []RoleNode{
				{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeOrganization},
				{ID: "2", Code: "parent", ScopeType: domain.ScopeTenant},
			},
			policy:   Policy{Role: "parent", Resource: "user:read", Action: "read", Effect: "allow"},
			wantWide: false,
		},
		{
			name:     "cycle terminates",
			nodes:    []RoleNode{{ID: "1", Code: "child", ParentID: "2", ScopeType: domain.ScopeTenant}, {ID: "2", Code: "parent", ParentID: "1", ScopeType: domain.ScopeTenant}},
			policy:   Policy{Role: "unrelated", Resource: "user:read", Action: "read", Effect: "allow"},
			wantWide: false,
		},
		{
			name:     "direct role grants",
			nodes:    []RoleNode{{ID: "1", Code: "child", ScopeType: domain.ScopeTenant}},
			policy:   Policy{Role: "child", Resource: "user:read", Action: "read", Effect: "allow"},
			wantWide: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			view := scopeView(tc.nodes, []Policy{tc.policy}, []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "child"}}, nil)
			got := ScopeForPolicy(view, "t1", "u1", "user:read", "read")
			if got.TenantWide != tc.wantWide {
				t.Fatalf("TenantWide = %v, want %v", got.TenantWide, tc.wantWide)
			}
		})
	}
}

func TestScopeForPolicyDenyOverridesAllow(t *testing.T) {
	nodes := []RoleNode{{ID: "1", Code: "manager", ScopeType: domain.ScopeTenant}}
	policies := []Policy{
		{Role: "manager", Resource: "user:read", Action: "read", Effect: "allow"},
		{Role: "manager", Resource: "user:read", Action: "read", Effect: "deny"},
	}
	bindings := []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "manager"}}
	got := ScopeForPolicy(scopeView(nodes, policies, bindings, nil), "t1", "u1", "user:read", "read")
	if !got.Empty() || got.TenantWide {
		t.Fatalf("deny must remove the whole grant, got %+v", got)
	}
}

func TestScopeForPolicyUsesPermissionCodeCoordinate(t *testing.T) {
	nodes := []RoleNode{{ID: "1", Code: "manager", ScopeType: domain.ScopeTenant}}
	policies := []Policy{PolicyFromPermission("t1", "manager", "user:read", "read", "allow")}
	bindings := []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "manager"}}
	view := scopeView(nodes, policies, bindings, nil)

	if got := ScopeForPolicy(view, "t1", "u1", "user:read", "read"); !got.TenantWide {
		t.Fatal("declared permission code coordinate must be recognized")
	}
	// An HTTP route template is transport, never the policy object.
	if got := ScopeForPolicy(view, "t1", "u1", "/api/v1/users", "read"); !got.Empty() {
		t.Fatalf("route template must not match a code coordinate: %+v", got)
	}
}

func TestScopeForPolicyOrganizationInherit(t *testing.T) {
	nodes := []RoleNode{{ID: "1", Code: "orgmanager", ScopeType: domain.ScopeOrganization}}
	policies := []Policy{PolicyFromPermission("t1", "orgmanager", "org:read", "read", "allow")}
	bindings := []RoleBinding{{TenantID: "t1", Subject: "u1", Role: "orgmanager", OrgID: "a", Inherit: true}}
	paths := map[string]string{"a": "/a", "a1": "/a/a1", "b": "/b"}
	got := ScopeForPolicy(scopeView(nodes, policies, bindings, paths), "t1", "u1", "org:read", "read")
	if got.TenantWide || !got.Allows("a") || !got.Allows("a1") || got.Allows("b") {
		t.Fatalf("inherited scope = %+v", got)
	}
	if !got.Covers("a1", true) {
		t.Fatal("inherited scope must cover the proven subtree")
	}
}
