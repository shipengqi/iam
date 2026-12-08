package service

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
)

type memberReadPortStub struct {
	memberships  map[string][]domain.UserOrg
	roles        map[string][]string
	memberCalls  int
	roleCalls    int
	memberScope  datascope.Scope
	roleScope    datascope.Scope
	requestedIDs []string
}

func (p *memberReadPortStub) MembershipsForUsers(_ context.Context, scope datascope.Scope, ids []string) (map[string][]domain.UserOrg, error) {
	p.memberCalls++
	p.memberScope = scope
	p.requestedIDs = ids
	out := map[string][]domain.UserOrg{}
	for _, id := range ids {
		out[id] = p.memberships[id]
	}
	return out, nil
}

func (p *memberReadPortStub) RolesForUsers(_ context.Context, scope datascope.Scope, ids []string) (map[string][]string, error) {
	p.roleCalls++
	p.roleScope = scope
	out := map[string][]string{}
	for _, id := range ids {
		for _, role := range p.roles[id] {
			// Roles are encoded as "org:code" so the stub can honour the scope
			// it was given, just like the real SQL predicate does.
			parts := strings.SplitN(role, ":", 2)
			if len(parts) == 2 && scope.Allows(parts[0]) {
				out[id] = append(out[id], parts[1])
			} else if role == "tenant-role" && scope.TenantWide {
				out[id] = append(out[id], role)
			}
		}
	}
	return out, nil
}

func scopeOf(orgs ...string) datascope.Scope {
	s := datascope.Scope{Orgs: map[string]bool{}}
	for _, org := range orgs {
		s.Orgs[org] = true
	}
	return s
}

func memberOrg(id, userID, orgID string, primary bool) domain.UserOrg {
	return domain.UserOrg{ID: id, UserID: userID, OrgID: orgID, Status: domain.MembershipActive, IsPrimary: primary}
}

func memberReadUsers(ids ...string) []domain.User {
	out := make([]domain.User, 0, len(ids))
	for _, id := range ids {
		out = append(out, domain.User{ID: id, Username: id, Status: domain.AccountActive})
	}
	return out
}

func TestMemberReadKeepsIndependentFieldScopes(t *testing.T) {
	port := &memberReadPortStub{
		memberships: map[string][]domain.UserOrg{
			"u1": {memberOrg("m-a", "u1", "A", false), memberOrg("m-b", "u1", "B", true)},
		},
		roles: map[string][]string{"u1": {"A:role-a", "B:role-b"}},
	}
	read := newMemberRead(port, nil)
	members := scopeOf("A", "B")
	roles := scopeOf("A")
	views, err := read.project(context.Background(), memberScopes{members: members, roles: roles, canReadRoles: true}, memberReadUsers("u1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 {
		t.Fatalf("views = %+v", views)
	}
	if len(views[0].Memberships) != 2 || views[0].PrimaryOrgID != "B" {
		t.Fatalf("member visibility lost: %+v", views[0])
	}
	if !reflect.DeepEqual(views[0].Roles, []string{"role-a"}) {
		t.Fatalf("roles must use the role-query scope only: %+v", views[0].Roles)
	}
	if !reflect.DeepEqual(port.memberScope, members) || !reflect.DeepEqual(port.roleScope, roles) {
		t.Fatalf("scopes were swapped: members=%+v roles=%+v", port.memberScope, port.roleScope)
	}
}

func TestMemberReadDisjointScopesStayDisjoint(t *testing.T) {
	port := &memberReadPortStub{
		memberships: map[string][]domain.UserOrg{
			"u1": {memberOrg("m-a", "u1", "A", true), memberOrg("m-b", "u1", "B", false)},
		},
		roles: map[string][]string{"u1": {"A:role-a", "B:role-b"}},
	}
	read := newMemberRead(port, nil)
	views, err := read.project(context.Background(), memberScopes{
		members: scopeOf("A"), roles: scopeOf("B"), canReadRoles: true,
	}, memberReadUsers("u1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(views[0].Memberships) != 1 || views[0].Memberships[0].OrgID != "A" {
		t.Fatalf("memberships must stay in the member scope: %+v", views[0].Memberships)
	}
	if !reflect.DeepEqual(views[0].Roles, []string{"role-b"}) {
		t.Fatalf("roles must stay in the role-query scope: %+v", views[0].Roles)
	}
}

func TestMemberReadTenantWideRoleScopeAndHiddenPrimary(t *testing.T) {
	port := &memberReadPortStub{
		memberships: map[string][]domain.UserOrg{
			"u1": {memberOrg("m-a", "u1", "A", false), memberOrg("m-secret", "u1", "B", true)},
		},
		roles: map[string][]string{"u1": {"A:role-a", "tenant-role"}},
	}
	read := newMemberRead(port, nil)
	tenantWide := datascope.Scope{TenantID: "t1", TenantWide: true}
	views, err := read.project(context.Background(), memberScopes{
		members: scopeOf("A"), roles: tenantWide, canReadRoles: true,
	}, memberReadUsers("u1"))
	if err != nil {
		t.Fatal(err)
	}
	if views[0].PrimaryOrgID != "" {
		t.Fatalf("hidden primary organization must not be disclosed: %+v", views[0])
	}
	if !reflect.DeepEqual(views[0].Roles, []string{"role-a", "tenant-role"}) {
		t.Fatalf("tenant-wide role visibility lost: %+v", views[0].Roles)
	}
}

func TestMemberReadGroupsReadsForWholePage(t *testing.T) {
	port := &memberReadPortStub{roles: map[string][]string{"u1": {"A:role-a"}}}
	read := newMemberRead(port, nil)
	users := memberReadUsers("u1", "u2", "u3", "u4", "u5")
	views, err := read.project(context.Background(), memberScopes{
		members: scopeOf("A"), roles: scopeOf("A"), canReadRoles: true,
	}, users)
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != len(users) {
		t.Fatalf("views = %d, want %d", len(views), len(users))
	}
	if port.memberCalls != 1 || port.roleCalls != 1 {
		t.Fatalf("grouped reads must be one call each: members=%d roles=%d", port.memberCalls, port.roleCalls)
	}
	if !reflect.DeepEqual(port.requestedIDs, []string{"u1", "u2", "u3", "u4", "u5"}) {
		t.Fatalf("page ids = %+v", port.requestedIDs)
	}
}

func TestMemberReadWithoutRolePermissionOmitsRoles(t *testing.T) {
	port := &memberReadPortStub{roles: map[string][]string{"u1": {"A:role-a"}}}
	read := newMemberRead(port, nil)
	views, err := read.project(context.Background(), memberScopes{members: scopeOf("A")}, memberReadUsers("u1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(views[0].Roles) != 0 || port.roleCalls != 0 {
		t.Fatalf("no role-query permission must not read roles: %+v calls=%d", views[0], port.roleCalls)
	}
}

type lastLoginResolver struct{ scope datascope.Scope }

func (r lastLoginResolver) ResolveContext(context.Context, string, string) (datascope.Scope, error) {
	return r.scope, nil
}
func (r lastLoginResolver) Resolve(context.Context, string, string, string) (datascope.Scope, error) {
	return datascope.Scope{}, nil
}

// TestLastLoginOnlyInTenantWideView 保证组织级成员查询不泄露认证安全信息。
func TestLastLoginOnlyInTenantWideView(t *testing.T) {
	at := time.Date(2026, 12, 8, 12, 34, 56, 0, time.UTC)
	users := []domain.User{{ID: "u1", Username: "u1", Status: domain.AccountActive, LastLoginAt: &at}}
	for _, tc := range []struct {
		name  string
		scope datascope.Scope
		want  bool
	}{
		{"tenant-wide", datascope.Scope{TenantWide: true}, true},
		{"org-scoped", scopeOf("A"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port := &memberReadPortStub{memberships: map[string][]domain.UserOrg{}}
			read := newMemberRead(port, lastLoginResolver{scope: tc.scope})
			scopes, err := read.scopes(context.Background(), "/api/v1/users", "get")
			if err != nil {
				t.Fatal(err)
			}
			views, err := read.project(context.Background(), scopes, users)
			if err != nil {
				t.Fatal(err)
			}
			got := views[0].LastLoginAt != nil
			if got != tc.want {
				t.Fatalf("last_login_at present = %v, want %v", got, tc.want)
			}
		})
	}
}
