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
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// orgScope is a read-only ScopeResolver: the caller may observe o1 and no
// descendant proof is needed for these fixtures.
type orgScope struct{}

func (orgScope) ResolveContext(ctx context.Context, _, _ string) (datascope.Scope, error) {
	return orgScope{}.scope(ctx)
}

func (orgScope) Resolve(ctx context.Context, _, _, _ string) (datascope.Scope, error) {
	return orgScope{}.scope(ctx)
}

func (orgScope) scope(ctx context.Context) (datascope.Scope, error) {
	tenantID, ok := domain.TenantIDFromContext(ctx)
	if !ok {
		tenantID = ""
	}
	return datascope.Scope{
		TenantID: tenantID,
		Orgs:     map[string]bool{"o1": true},
		Paths:    map[string]string{"o1": "/o1"},
	}, nil
}

func scopedReadService(repo *stubRBACRepo) *service.RBACAdminService {
	return service.NewRBACAdminService(
		repo,
		repository.NewMemoryUserRepository(),
		repository.NewMemoryOrgRepository(),
		orgScope{},
		testsupport.NoopDelegationCatalog{},
	)
}

func scopedReadCtx() context.Context {
	return domain.WithUser(domain.WithTenant(context.Background(), "t_1"), "operator")
}

func TestScopedRoleListHidesTenantAndOtherOrgRoles(t *testing.T) {
	repo := newStubRBACRepo()
	repo.rolesPage = []domain.Role{
		{ID: "r1", TenantID: "t_1", Code: "org-role", ScopeType: domain.ScopeOrganization, OrgID: "o1"},
		{ID: "r2", TenantID: "t_1", Code: "other-org-role", ScopeType: domain.ScopeOrganization, OrgID: "o2"},
		{ID: "r3", TenantID: "t_1", Code: "tenant-role", ScopeType: domain.ScopeTenant},
	}
	svc := scopedReadService(repo)

	roles, total, err := svc.ListRoles(scopedReadCtx(), "", 0, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(roles) != 1 || roles[0].ID != "r1" {
		t.Fatalf("scoped roles = %+v total=%d, want only r1", roles, total)
	}

	// Tenant-wide callers keep the repository's native page and total.
	wide := service.NewRBACAdminService(repo, repository.NewMemoryUserRepository(),
		repository.NewMemoryOrgRepository(), testsupport.TenantWideScope{}, testsupport.NoopDelegationCatalog{})
	ctx := domain.WithTenant(context.Background(), "t_1")
	roles, total, err = wide.ListRoles(ctx, "", 0, 10, "")
	if err != nil || total != 3 || len(roles) != 3 {
		t.Fatalf("tenant-wide roles = %+v total=%d err=%v", roles, total, err)
	}
}

func TestScopedPermissionListRequiresTenantWideRead(t *testing.T) {
	repo := newStubRBACRepo()
	repo.permissionsPage = []domain.Permission{{ID: "p1", TenantID: "t_1", Code: "user:read"}}
	svc := scopedReadService(repo)

	_, _, err := svc.ListPermissions(scopedReadCtx(), "", 0, 10)
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
		t.Fatalf("org-scoped ListPermissions err = %v, want 403 FORBIDDEN", err)
	}
}

func TestScopedBindingPageHidesTenantAndOtherOrgGrants(t *testing.T) {
	repo := newStubRBACRepo()
	repo.bindingsPage = []domain.RoleBinding{
		{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1", OrgID: "o1"},
		{ID: "b2", TenantID: "t_1", UserID: "u2", RoleID: "r1", OrgID: "o2"},
		{ID: "b3", TenantID: "t_1", UserID: "u3", RoleID: "r1"},
	}
	svc := scopedReadService(repo)

	list, total, err := svc.ListBindingsPage(scopedReadCtx(), "", "", "", 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(list) != 1 || list[0].ID != "b1" {
		t.Fatalf("scoped bindings = %+v total=%d, want only b1", list, total)
	}
}

// 组织范围与调用方的分页窗口必须原样交给仓储：筛选发生在 SQL，
// 服务层不再用 limit=-1 拉全租户再筛（ADMIN-23）。
func TestScopedReadsPushScopeAndPageWindowIntoRepository(t *testing.T) {
	repo := newStubRBACRepo()
	repo.rolesPage = []domain.Role{{ID: "r1", TenantID: "t_1", ScopeType: domain.ScopeOrganization, OrgID: "o1"}}
	repo.bindingsPage = []domain.RoleBinding{{ID: "b1", TenantID: "t_1", UserID: "u1", RoleID: "r1", OrgID: "o1"}}
	svc := scopedReadService(repo)

	if _, _, err := svc.ListRoles(scopedReadCtx(), "", 0, 10, ""); err != nil {
		t.Fatal(err)
	}
	if repo.rolesScope.TenantWide {
		t.Fatal("scoped role list must pass the caller's organization scope")
	}
	if orgs := repo.rolesScope.OrgIDs(); len(orgs) != 1 || orgs[0] != "o1" {
		t.Fatalf("role list scope orgs = %v, want [o1]", orgs)
	}
	if repo.rolesPageLimit != 10 {
		t.Fatalf("role list must keep the requested page window, got limit=%d", repo.rolesPageLimit)
	}

	if _, _, err := svc.ListBindingsPage(scopedReadCtx(), "", "", "", 0, 5); err != nil {
		t.Fatal(err)
	}
	if repo.bindingsPageScope.TenantWide {
		t.Fatal("scoped binding list must pass the caller's organization scope")
	}
	if repo.bindingsPageLimit != 5 {
		t.Fatalf("binding list must keep the requested page window, got limit=%d", repo.bindingsPageLimit)
	}

	wide := service.NewRBACAdminService(repo, repository.NewMemoryUserRepository(),
		repository.NewMemoryOrgRepository(), testsupport.TenantWideScope{}, testsupport.NoopDelegationCatalog{})
	if _, _, err := wide.ListRoles(domain.WithTenant(context.Background(), "t_1"), "", 0, 10, ""); err != nil {
		t.Fatal(err)
	}
	if !repo.rolesScope.TenantWide {
		t.Fatal("tenant-wide caller must read without an organization filter")
	}
}

func TestScopedRolePermissionsRequireVisibleRole(t *testing.T) {
	repo := newStubRBACRepo()
	repo.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "outside", ScopeType: domain.ScopeOrganization, OrgID: "o2"}
	repo.rolePermissions = []domain.RolePermission{{TenantID: "t_1", RoleID: "r1", PermissionID: "p1"}}
	svc := scopedReadService(repo)

	got, err := svc.ListRolePermissions(scopedReadCtx(), "r1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("role-permission rows leaked outside read scope: %+v", got)
	}
}

func TestListRolesEmbedsPermissionIDsWithOneBatchRead(t *testing.T) {
	repo := newStubRBACRepo()
	repo.rolesPage = []domain.Role{
		{ID: "r1", TenantID: "t_1", Code: "admin", ScopeType: domain.ScopeOrganization, OrgID: "o1"},
		{ID: "r2", TenantID: "t_1", Code: "viewer", ScopeType: domain.ScopeOrganization, OrgID: "o1"},
		{ID: "r3", TenantID: "t_1", Code: "empty", ScopeType: domain.ScopeOrganization, OrgID: "o1"},
	}
	repo.rolePermissions = []domain.RolePermission{
		{TenantID: "t_1", RoleID: "r1", PermissionID: "p1"},
		{TenantID: "t_1", RoleID: "r1", PermissionID: "p2"},
		{TenantID: "t_1", RoleID: "r2", PermissionID: "p2"},
	}
	svc := scopedReadService(repo)

	roles, total, err := svc.ListRoles(scopedReadCtx(), "", 0, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if total != 3 || len(roles) != 3 {
		t.Fatalf("roles = %+v total=%d, want 3", roles, total)
	}
	if repo.rolePermissionBatchCalls != 1 {
		t.Fatalf("batch permission read calls = %d, want 1", repo.rolePermissionBatchCalls)
	}
	if repo.rolePermissionSingleCalls != 0 {
		t.Fatalf("per-role permission read calls = %d, want 0", repo.rolePermissionSingleCalls)
	}
	got := map[string][]string{}
	for _, role := range roles {
		got[role.ID] = role.PermissionIDs
	}
	if len(got["r1"]) != 2 || got["r1"][0] != "p1" || got["r1"][1] != "p2" {
		t.Fatalf("r1 permission ids = %v, want [p1 p2]", got["r1"])
	}
	if len(got["r2"]) != 1 || got["r2"][0] != "p2" {
		t.Fatalf("r2 permission ids = %v, want [p2]", got["r2"])
	}
	if got["r3"] == nil || len(got["r3"]) != 0 {
		t.Fatalf("r3 permission ids = %#v, want empty non-nil slice", got["r3"])
	}
}
