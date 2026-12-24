package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

type fakeEffective struct {
	bindings []iamrbac.RoleBinding
	err      error
}

func (f fakeEffective) LoadForGroup(context.Context, string, string) ([]iamrbac.RoleBinding, error) {
	return f.bindings, f.err
}

// grantScopes answers each permission coordinate independently so a test can
// model an operator who holds some coordinates tenant-wide and others only
// inside one organization (or not at all).
//
// Coordinates are keyed by the permission code the contract declares as the
// resource (e.g. "group-binding:create"), because that is the object the
// authorize middleware resolves. The action is only recorded, not matched.
type grantScopes struct {
	tenantWide map[string]bool
	orgs       map[string]map[string]bool
	err        error
	calls      []scopeCall
}

type scopeCall struct{ resource, action string }

func (s *grantScopes) ResolveContext(_ context.Context, resource, action string) (datascope.Scope, error) {
	s.calls = append(s.calls, scopeCall{resource, action})
	if s.err != nil {
		return datascope.Scope{}, s.err
	}
	if s.tenantWide[resource] {
		return datascope.Scope{TenantID: "t1", TenantWide: true, Orgs: map[string]bool{}}, nil
	}
	if orgs := s.orgs[resource]; len(orgs) > 0 {
		return datascope.Scope{TenantID: "t1", Orgs: orgs}, nil
	}
	return datascope.Scope{TenantID: "t1", Orgs: map[string]bool{}}, nil
}

func (s *grantScopes) Resolve(ctx context.Context, _, resource, action string) (datascope.Scope, error) {
	return s.ResolveContext(ctx, resource, action)
}

// orgScopedGroupManager holds every group-binding coordinate only inside one
// organization: exactly the caller ADMIN-05 item 1 escalated from.
func orgScopedGroupManager() *grantScopes {
	return &grantScopes{orgs: map[string]map[string]bool{
		"group-binding:create":       {"org_a": true},
		"group-binding:delete":       {"org_a": true},
		"group-binding:read":         {"org_a": true},
		"group-effective-grant:read": {"org_a": true},
		"group:read":                 {"org_a": true},
	}}
}

func tenantWideGroupManager(permissions ...string) *grantScopes {
	wide := map[string]bool{
		"group-binding:create":       true,
		"group-binding:delete":       true,
		"group-binding:read":         true,
		"group-effective-grant:read": true,
		"group:read":                 true,
	}
	for _, key := range permissions {
		wide[key] = true
	}
	return &grantScopes{tenantWide: wide}
}

// grantFixture seeds one tenant-scope role carrying user:read and one reserved
// superadmin role, then builds the service with the supplied authority.
func grantFixture(t *testing.T, scopes service.ScopeResolver) (*service.GroupGrantService, *repository.MemoryGroupGrantRepository) {
	t.Helper()
	repo := repository.NewMemoryGroupGrantRepository()
	repo.Seed(domain.SCIMGroup{ID: "g1", TenantID: "t1", DisplayName: "Readers"},
		domain.Role{ID: "r1", TenantID: "t1", Code: "reader", ScopeType: domain.ScopeTenant})
	repo.Seed(domain.SCIMGroup{ID: "g2", TenantID: "t1", DisplayName: "Admins"},
		domain.Role{ID: "super", TenantID: "t1", Code: "superadmin", ScopeType: domain.ScopeTenant})
	repo.SeedRolePermissions("r1", domain.Permission{
		ID: "p1", TenantID: "t1", Code: "user:read", Resource: "user", Action: "read", Effect: "allow",
	})
	svc := service.NewGroupGrantService(repo, fakeEffective{bindings: []iamrbac.RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "reader"},
	}}, scopes, service.NewRoleAuthority(repo, repo, repo, scopes))
	return svc, repo
}

func assertStateUnavailable(t *testing.T, err error) {
	t.Helper()
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable || apiErr.HTTPStatus != 503 {
		t.Fatalf("want 503 STATE_UNAVAILABLE, got %v", err)
	}
}

func grantCtx() context.Context {
	return domain.WithTenant(domain.WithUser(context.Background(), "u_operator"), "t1")
}

func TestGroupGrantServiceValidationAndLifecycle(t *testing.T) {
	ctx := grantCtx()
	svc, _ := grantFixture(t, tenantWideGroupManager("user:read"))

	if _, err := svc.Create(ctx, service.GroupBindingInput{GroupID: " ", RoleID: "r1"}); err == nil {
		t.Fatal("empty group must be rejected")
	}
	if _, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "super"}); err == nil {
		t.Fatal("superadmin must be rejected")
	}
	binding, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"})
	if err != nil || binding.ID == "" {
		t.Fatalf("create = %+v / %v", binding, err)
	}
	if _, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"}); err == nil {
		t.Fatal("duplicate active binding must be rejected")
	}
	list, err := svc.List(ctx, "g1")
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v / %v", list, err)
	}
	effective, err := svc.EffectiveGrants(ctx, "g1")
	if err != nil || len(effective) != 1 || effective[0].UserID != "u1" || effective[0].Role != "reader" {
		t.Fatalf("effective = %+v / %v", effective, err)
	}
	if err := svc.Revoke(ctx, binding.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, binding.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("second revoke = %v", err)
	}
	list, err = svc.List(ctx, "g1")
	if err != nil || len(list) != 0 {
		t.Fatalf("list after revoke = %+v / %v", list, err)
	}
}

func TestGroupGrantServiceTenantAndReaderFailClosed(t *testing.T) {
	repo := repository.NewMemoryGroupGrantRepository()
	svc := service.NewGroupGrantService(repo, nil, testsupport.TenantWideScope{},
		service.NewRoleAuthority(repo, repo, repo, testsupport.TenantWideScope{}))
	if _, err := svc.Create(context.Background(), service.GroupBindingInput{GroupID: "g1", RoleID: "r1"}); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("create without tenant = %v", err)
	}
	ctx := domain.WithTenant(context.Background(), "t1")
	if _, err := svc.EffectiveGrants(ctx, "g1"); err == nil {
		t.Fatal("effective grants without reader must fail closed")
	}
}

// ADMIN-05 item 1: an operator who holds group-binding authority only inside
// one organization must not be able to bind a tenant-scope role to a group.
// The binding is inherited by every member of the group, including members
// outside that organization.
func TestGroupGrantWritesRequireTenantWideScope(t *testing.T) {
	ctx := grantCtx()
	svc, repo := grantFixture(t, orgScopedGroupManager())

	_, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"})
	assertForbidden(t, err)
	if list, listErr := repo.List(ctx, "g1"); listErr != nil || len(list) != 0 {
		t.Fatalf("rejected create must not persist: %+v / %v", list, listErr)
	}

	// 撤销同样是租户级写：组织级调用方不能靠猜 id 解除别人的绑定。
	assertForbidden(t, svc.Revoke(ctx, "b_unknown"))

	// ADR-0015：组绑定与组目录均为 TenantOnly，组织级调用方统一返回 403。
	if _, listErr := svc.List(ctx, "g1"); listErr == nil {
		t.Fatal("org-scoped list must be forbidden")
	} else {
		assertForbidden(t, listErr)
	}
	if _, listErr := svc.ListGroups(ctx, 0, 10); listErr == nil {
		t.Fatal("org-scoped groups list must be forbidden")
	} else {
		assertForbidden(t, listErr)
	}
	if _, listErr := svc.EffectiveGrants(ctx, "g1"); listErr == nil {
		t.Fatal("org-scoped effective grants must be forbidden")
	} else {
		assertForbidden(t, listErr)
	}
}

// An unresolvable scope is "cannot decide", not "allowed": the write is refused
// and nothing is persisted.
func TestGroupGrantWritesFailClosedWhenScopeUnavailable(t *testing.T) {
	ctx := grantCtx()
	scopes := tenantWideGroupManager("user:read")
	scopes.err = errors.New("policy store unavailable")
	svc, repo := grantFixture(t, scopes)

	_, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"})
	assertStateUnavailable(t, err)
	if list, listErr := repo.List(ctx, "g1"); listErr != nil || len(list) != 0 {
		t.Fatalf("rejected create must not persist: %+v / %v", list, listErr)
	}
}

// A tenant-wide group manager still has to hold the permissions the role
// confers: group-binding:create alone must not let it hand out user:read (or
// anything stronger) to every member of a group.
func TestGroupGrantRequiresCallerPermissionSuperset(t *testing.T) {
	ctx := grantCtx()

	svc, repo := grantFixture(t, tenantWideGroupManager()) // 不持有 user:read
	_, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"})
	assertForbidden(t, err)
	if list, listErr := repo.List(ctx, "g1"); listErr != nil || len(list) != 0 {
		t.Fatalf("rejected create must not persist: %+v / %v", list, listErr)
	}

	// 只在某个组织内持有该权限，同样不足以挂到租户级组绑定上。
	partial := tenantWideGroupManager()
	partial.orgs = map[string]map[string]bool{"user:read": {"org_a": true}}
	svc, _ = grantFixture(t, partial)
	_, err = svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"})
	assertForbidden(t, err)

	// 持有该权限的租户级管理员可以绑定。
	svc, _ = grantFixture(t, tenantWideGroupManager("user:read"))
	if _, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"}); err != nil {
		t.Fatalf("tenant-wide superset must be accepted: %v", err)
	}
}

// deny 权限只削减能力，不构成提权，因此不要求调用方持有。
func TestGroupGrantSkipsDenyPermissionsInSupersetCheck(t *testing.T) {
	repo := repository.NewMemoryGroupGrantRepository()
	repo.Seed(domain.SCIMGroup{ID: "g1", TenantID: "t1", DisplayName: "Readers"},
		domain.Role{ID: "r1", TenantID: "t1", Code: "reader", ScopeType: domain.ScopeTenant})
	repo.SeedRolePermissions("r1", domain.Permission{
		ID: "p1", TenantID: "t1", Code: "audit:read", Resource: "audit", Action: "read", Effect: "deny",
	})
	scopes := tenantWideGroupManager()
	svc := service.NewGroupGrantService(repo, nil, scopes, service.NewRoleAuthority(repo, repo, repo, scopes))
	if _, err := svc.Create(grantCtx(), service.GroupBindingInput{GroupID: "g1", RoleID: "r1"}); err != nil {
		t.Fatalf("deny-only role must be bindable: %v", err)
	}
}

// 继承链上的权限同样是「角色携带的权限」：绑定子角色等于把父角色的能力
// 一并授予组成员，超集校验必须沿 parent_id 走完。
func TestGroupGrantSupersetFollowsRoleInheritance(t *testing.T) {
	repo := repository.NewMemoryGroupGrantRepository()
	repo.Seed(domain.SCIMGroup{ID: "g1", TenantID: "t1", DisplayName: "Readers"},
		domain.Role{ID: "r_child", TenantID: "t1", Code: "reader", ScopeType: domain.ScopeTenant, ParentID: "r_parent"})
	repo.SeedRole(domain.Role{ID: "r_parent", TenantID: "t1", Code: "tenant-admin", ScopeType: domain.ScopeTenant})
	repo.SeedRolePermissions("r_child", domain.Permission{
		ID: "p_read", TenantID: "t1", Code: "user:read", Resource: "user", Action: "read", Effect: "allow",
	})
	repo.SeedRolePermissions("r_parent", domain.Permission{
		ID: "p_delete", TenantID: "t1", Code: "user:delete", Resource: "user", Action: "delete", Effect: "allow",
	})

	// 只持有直接权限 user:read：继承来的 user:delete 仍应拦住这次绑定。
	scopesRead := tenantWideGroupManager("user:read")
	svc := service.NewGroupGrantService(repo, nil, scopesRead, service.NewRoleAuthority(repo, repo, repo, scopesRead))
	_, err := svc.Create(grantCtx(), service.GroupBindingInput{GroupID: "g1", RoleID: "r_child"})
	assertForbidden(t, err)

	// 两级的权限都持有才放行。
	scopesFull := tenantWideGroupManager("user:read", "user:delete")
	svc = service.NewGroupGrantService(repo, nil, scopesFull, service.NewRoleAuthority(repo, repo, repo, scopesFull))
	if _, err := svc.Create(grantCtx(), service.GroupBindingInput{GroupID: "g1", RoleID: "r_child"}); err != nil {
		t.Fatalf("full superset must be accepted: %v", err)
	}
}
