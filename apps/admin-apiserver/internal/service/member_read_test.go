package service

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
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
	read := newMemberRead(port, nil, emptyMemberLockouts{})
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
	read := newMemberRead(port, nil, emptyMemberLockouts{})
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
	read := newMemberRead(port, nil, emptyMemberLockouts{})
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
	read := newMemberRead(port, nil, emptyMemberLockouts{})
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
	read := newMemberRead(port, nil, emptyMemberLockouts{})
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
			read := newMemberRead(port, lastLoginResolver{scope: tc.scope}, emptyMemberLockouts{})
			scopes, err := read.scopes(context.Background(), "getUser")
			if err != nil {
				t.Fatal(err)
			}
			views, err := read.project(memberCtx(), scopes, users)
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

// recordingResolver records the semantic coordinates the read module asks for.
// It must receive permissions.code / action values, never HTTP templates.
type recordingResolver struct {
	scope, roleScope         datascope.Scope
	resource, action         string
	roleResource, roleAction string
}

func (r *recordingResolver) ResolveContext(_ context.Context, resource, action string) (datascope.Scope, error) {
	r.resource, r.action = resource, action
	return r.scope, nil
}

func (r *recordingResolver) Resolve(_ context.Context, _ string, resource, action string) (datascope.Scope, error) {
	r.roleResource, r.roleAction = resource, action
	return r.roleScope, nil
}

// memberRepoStub is a structural MemberRepository. Only TransitionMembership
// captures state; the read methods return empty pages.
type memberRepoStub struct {
	transitionScope datascope.Scope
}

func (s *memberRepoStub) ListScoped(context.Context, datascope.Scope, string, string, string, int, int) ([]domain.User, error) {
	return []domain.User{}, nil
}

func (s *memberRepoStub) CountScoped(context.Context, datascope.Scope, string, string, string) (int64, error) {
	return 0, nil
}

func (s *memberRepoStub) GetScoped(context.Context, datascope.Scope, string) (*domain.User, error) {
	return &domain.User{ID: "u1"}, nil
}

func (s *memberRepoStub) MembershipsForUsers(context.Context, datascope.Scope, []string) (map[string][]domain.UserOrg, error) {
	return map[string][]domain.UserOrg{}, nil
}

func (s *memberRepoStub) RolesForUsers(context.Context, datascope.Scope, []string) (map[string][]string, error) {
	return map[string][]string{}, nil
}

func (s *memberRepoStub) TransitionMembership(_ context.Context, scope datascope.Scope, _, _ string) error {
	s.transitionScope = scope
	return nil
}

func (s *memberRepoStub) AddMembership(context.Context, datascope.Scope, string, string) error {
	return nil
}

func memberCtx() context.Context {
	return domain.WithUser(domain.WithTenant(context.Background(), "t1"), "u1")
}

// TestMemberReadResolvesSemanticPermissionCoordinates proves a route ID is
// translated to the contract's semantic policy coordinate (ADMIN-03), not the
// HTTP template or verb that used to be passed here.
func TestMemberReadResolvesSemanticPermissionCoordinates(t *testing.T) {
	resolver := &recordingResolver{
		scope:     datascope.Scope{TenantID: "t1", TenantWide: true},
		roleScope: scopeOf("A"),
	}
	read := newMemberRead(&memberReadPortStub{}, resolver, emptyMemberLockouts{})
	if _, err := read.scopes(memberCtx(), "getUser"); err != nil {
		t.Fatal(err)
	}
	if resolver.resource != "user:read" || resolver.action != "read" {
		t.Fatalf("member coordinate = %q/%q, want user:read/read", resolver.resource, resolver.action)
	}
	if resolver.roleResource != "binding:read" || resolver.roleAction != "read" {
		t.Fatalf("role coordinate = %q/%q, want binding:read/read", resolver.roleResource, resolver.roleAction)
	}
}

// TestMemberReadFailsClosedOnUndeclaredRoute proves an HTTP template or an
// unknown route ID can never become a policy object.
func TestMemberReadFailsClosedOnUndeclaredRoute(t *testing.T) {
	read := newMemberRead(&memberReadPortStub{}, &recordingResolver{}, emptyMemberLockouts{})
	_, err := read.scopes(context.Background(), "/api/v1/users")
	if err == nil {
		t.Fatal("undeclared route must fail closed")
	}
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
		t.Fatalf("err = %v, want %s", err, response.CodeForbidden)
	}
}

// TestMemberServiceListUsesRouteCoordinate covers an org-scoped route: the
// declared coordinate is org-user:read/read.
func TestMemberServiceListUsesRouteCoordinate(t *testing.T) {
	resolver := &recordingResolver{scope: datascope.Scope{TenantID: "t1", TenantWide: true}}
	svc := NewMemberService(&memberRepoStub{}, resolver, emptyMemberLockouts{})
	if _, err := svc.List(memberCtx(), "listOrgUsers", "", "", "", 0, 10); err != nil {
		t.Fatal(err)
	}
	if resolver.resource != "org-user:read" || resolver.action != "read" {
		t.Fatalf("list coordinate = %q/%q, want org-user:read/read", resolver.resource, resolver.action)
	}
}

func TestMemberReadExcludesEndedMembershipsAndHidesSecurityFieldsForOrgScope(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	endedAt := now.Add(-time.Hour)
	u := domain.User{
		ID: "u1", TenantID: "t1", Username: "alice", DisplayName: "Alice",
		Email: "alice@example.com", Status: domain.AccountActive,
		EmailVerifiedAt: &now, LastLoginAt: &now,
	}
	port := &memberReadPortStub{
		memberships: map[string][]domain.UserOrg{
			"u1": {
				{ID: "m_ended", UserID: "u1", OrgID: "A", Status: domain.MembershipEnded, EndedAt: &endedAt, IsPrimary: true},
				{ID: "m_active", UserID: "u1", OrgID: "A", Status: domain.MembershipActive, IsPrimary: false},
			},
		},
	}

	read := newMemberRead(port, &recordingResolver{}, emptyMemberLockouts{})
	views, err := read.project(memberCtx(), memberScopes{members: scopeOf("A")}, []domain.User{u})
	if err != nil {
		t.Fatal(err)
	}
	if len(views) != 1 {
		t.Fatalf("views = %d, want 1", len(views))
	}
	if len(views[0].Memberships) != 1 || views[0].Memberships[0].Status != domain.MembershipActive {
		t.Fatalf("ended membership leaked: %+v", views[0].Memberships)
	}
	if views[0].PrimaryOrgID != "" {
		t.Fatalf("ended primary membership leaked PrimaryOrgID = %q", views[0].PrimaryOrgID)
	}
	if views[0].EmailVerifiedAt != nil || views[0].LastLoginAt != nil {
		t.Fatalf("org-scoped view populated security fields: %+v", views[0])
	}
	raw, err := json.Marshal(views[0])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"locked_until", "email_verified_at", "last_login_at"} {
		if _, ok := m[key]; ok {
			t.Fatalf("org-scoped JSON leaked %q: %s", key, string(raw))
		}
	}

	// TenantWide view emits security fields including explicit null when unset.
	unverified := u
	unverified.EmailVerifiedAt = nil
	wideViews, err := read.project(memberCtx(), memberScopes{members: datascope.Scope{TenantID: "t1", TenantWide: true}}, []domain.User{unverified})
	if err != nil {
		t.Fatal(err)
	}
	rawWide, err := json.Marshal(wideViews[0])
	if err != nil {
		t.Fatal(err)
	}
	var mw map[string]any
	if err := json.Unmarshal(rawWide, &mw); err != nil {
		t.Fatal(err)
	}
	if _, ok := mw["email_verified_at"]; !ok {
		t.Fatalf("tenant-wide JSON omitted email_verified_at: %s", string(rawWide))
	}
	if _, ok := mw["locked_until"]; !ok {
		t.Fatalf("tenant-wide JSON omitted locked_until: %s", string(rawWide))
	}
	if mw["last_login_at"] == nil {
		t.Fatalf("tenant-wide JSON omitted last_login_at: %s", string(rawWide))
	}
}

// TestSetMembershipStatusUsesRouteCoordinate proves the write side also uses the
// declared semantic coordinate and hands that scope to the repository.
func TestSetMembershipStatusUsesRouteCoordinate(t *testing.T) {
	resolver := &recordingResolver{scope: scopeOf("A")}
	repo := &memberRepoStub{}
	svc := NewMemberService(repo, resolver, emptyMemberLockouts{})
	if err := svc.SetMembershipStatus(memberCtx(), "setMembershipStatus", "m1", domain.MembershipSuspended); err != nil {
		t.Fatal(err)
	}
	if resolver.resource != "membership-statu:update" || resolver.action != "update" {
		t.Fatalf("transition coordinate = %q/%q, want membership-statu:update/update", resolver.resource, resolver.action)
	}
	if !repo.transitionScope.Allows("A") {
		t.Fatalf("repository got empty transition scope: %+v", repo.transitionScope)
	}
}

// emptyMemberLockouts supplies complete authoritative unlocked state in tests.
type emptyMemberLockouts struct{}

func (emptyMemberLockouts) Read(_ context.Context, _ string, ids []string) (map[string]*time.Time, error) {
	out := make(map[string]*time.Time, len(ids))
	for _, id := range ids {
		out[id] = nil
	}
	return out, nil
}
func (s *memberRepoStub) ReplaceMemberships(context.Context, datascope.Scope, string, []domain.UserOrg) error {
	return nil
}

func TestMemberAssignmentsUseTheirOwnTenantPermissions(t *testing.T) {
	for _, tc := range []struct {
		name, resource, action string
		call                   func(*MemberService) error
	}{
		{"replace", "user-org:update", "update", func(s *MemberService) error { _, err := s.SetOrgs(memberCtx(), "u1", []string{"A"}); return err }},
		{"add", "membership:create", "create", func(s *MemberService) error { _, err := s.AddMembership(memberCtx(), "u1", "A"); return err }},
		{"read", "user-org:read", "read", func(s *MemberService) error { _, err := s.GetUserOrgs(memberCtx(), "u1"); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := &recordingResolver{scope: datascope.Scope{TenantID: "t1", TenantWide: true}}
			svc := NewMemberService(&memberRepoStub{}, resolver, emptyMemberLockouts{})
			if err := tc.call(svc); err != nil {
				t.Fatal(err)
			}
			if resolver.resource != tc.resource || resolver.action != tc.action {
				t.Fatalf("coordinate = %s/%s, want %s/%s", resolver.resource, resolver.action, tc.resource, tc.action)
			}
			resolver.scope = scopeOf("A")
			var apiErr *response.APIError
			if err := tc.call(svc); !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
				t.Fatalf("organization authority must not allow tenant assignments: %v", err)
			}
		})
	}
}

type countingMemberLockouts struct{ calls int }

func (c *countingMemberLockouts) Read(context.Context, string, []string) (map[string]*time.Time, error) {
	c.calls++
	return nil, errors.New("empty page must not read lockout state")
}

func TestEmptyMemberPagesDoNotReadLockoutState(t *testing.T) {
	reader := &countingMemberLockouts{}
	resolver := &recordingResolver{scope: datascope.Scope{TenantID: "t1", TenantWide: true}}
	svc := NewMemberService(&memberRepoStub{}, resolver, reader)
	page, err := svc.List(memberCtx(), "listUsers", "", "", "", 0, 10)
	if err != nil || page.Items == nil || len(page.Items) != 0 {
		t.Fatalf("empty list: %+v, %v", page, err)
	}
	items, err := svc.Export(memberCtx(), "exportUsers", "")
	if err != nil || items == nil || len(items) != 0 {
		t.Fatalf("empty export: %+v, %v", items, err)
	}
	if reader.calls != 0 {
		t.Fatalf("empty reads made %d RPCs", reader.calls)
	}
}
