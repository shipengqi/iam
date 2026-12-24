package service_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

// permissionAuthorityRepo reuses the binding fixture stub and adds the
// permission / role-permission writes this file asserts on.
type permissionAuthorityRepo struct {
	*stubRBACRepo
	permissions map[string]*domain.Permission
	rolePerms   map[string][]domain.RolePermission
	created     []*domain.Permission
	deleted     []string
	granted     []string
	revoked     []string
}

func newPermissionAuthorityRepo() *permissionAuthorityRepo {
	return &permissionAuthorityRepo{
		stubRBACRepo: newStubRBACRepo(),
		permissions:  map[string]*domain.Permission{},
		rolePerms:    map[string][]domain.RolePermission{},
	}
}

func (r *permissionAuthorityRepo) CreateRole(_ context.Context, role *domain.Role) error {
	if role.ID == "" {
		role.ID = "r_" + role.Code
	}
	clone := *role
	r.roles[role.ID] = &clone
	return nil
}

func (r *permissionAuthorityRepo) UpdateRole(_ context.Context, role *domain.Role) error {
	clone := *role
	r.roles[role.ID] = &clone
	return nil
}

func (r *permissionAuthorityRepo) ListRolePermissions(_ context.Context, roleID string) ([]domain.RolePermission, error) {
	return append([]domain.RolePermission(nil), r.rolePerms[roleID]...), nil
}

func (r *permissionAuthorityRepo) ListRolePermissionIDsByRoles(_ context.Context, roleIDs []string) (map[string][]string, error) {
	out := make(map[string][]string, len(roleIDs))
	for _, roleID := range roleIDs {
		for _, link := range r.rolePerms[roleID] {
			out[roleID] = append(out[roleID], link.PermissionID)
		}
	}
	return out, nil
}

func (r *permissionAuthorityRepo) CreatePermission(_ context.Context, p *domain.Permission) error {
	r.created = append(r.created, p)
	return nil
}

func (r *permissionAuthorityRepo) GetPermission(_ context.Context, id string) (*domain.Permission, error) {
	p, ok := r.permissions[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	clone := *p
	return &clone, nil
}

func (r *permissionAuthorityRepo) ListPermissionsByIDs(_ context.Context, ids []string) ([]domain.Permission, error) {
	out := make([]domain.Permission, 0, len(ids))
	for _, id := range ids {
		if p, ok := r.permissions[id]; ok {
			out = append(out, *p)
		}
	}
	return out, nil
}

func (r *permissionAuthorityRepo) DeletePermission(_ context.Context, id string) error {
	r.deleted = append(r.deleted, id)
	return nil
}

func (r *permissionAuthorityRepo) GrantPermission(_ context.Context, _, roleID, permissionID string) error {
	r.granted = append(r.granted, roleID+"/"+permissionID)
	return nil
}

func (r *permissionAuthorityRepo) RevokePermission(_ context.Context, _, roleID, permissionID string) error {
	r.revoked = append(r.revoked, roleID+"/"+permissionID)
	return nil
}

func permissionFixture(t *testing.T, scopes service.ScopeResolver) (*service.RBACAdminService, *permissionAuthorityRepo) {
	t.Helper()
	repo := newPermissionAuthorityRepo()
	repo.roles["r_tenant"] = &domain.Role{ID: "r_tenant", TenantID: "t1", Code: "tenant-reader", ScopeType: domain.ScopeTenant}
	repo.roles["r_org"] = &domain.Role{ID: "r_org", TenantID: "t1", Code: "org-reader", ScopeType: domain.ScopeOrganization, OrgID: "org_a"}
	repo.permissions["p_read"] = &domain.Permission{ID: "p_read", TenantID: "t1", Code: "user:read", Resource: "user", Action: "read", Effect: "allow"}
	repo.permissions["p_deny"] = &domain.Permission{ID: "p_deny", TenantID: "t1", Code: "audit:read", Resource: "audit", Action: "read", Effect: "deny"}
	svc := service.NewRBACAdminService(repo, repository.NewMemoryUserRepository(),
		repository.NewMemoryOrgRepository(), scopes, testsupport.NoopDelegationCatalog{})
	return svc, repo
}

// ADMIN-05 item 2: permission and SoD mutations are tenant-level facts. They
// previously relied on the action alone, so an operator holding the action in
// one organization could add permission coordinates or drop exclusion rules
// for the whole tenant.
func TestPermissionAndExclusionMutationsRequireTenantWideScope(t *testing.T) {
	ctx := grantCtx()

	scoped := &grantScopes{orgs: map[string]map[string]bool{
		"permission:create":     {"org_a": true},
		"permission:delete":     {"org_a": true},
		"role-exclusion:create": {"org_a": true},
		"role-exclusion:delete": {"org_a": true},
	}}
	svc, repo := permissionFixture(t, scoped)

	_, err := svc.CreatePermission(ctx, service.PermissionInput{
		Code: "user:delete", Resource: "user", Action: "delete",
	})
	assertForbidden(t, err)
	if len(repo.created) != 0 {
		t.Fatalf("org-scoped create must not persist: %+v", repo.created)
	}
	assertForbidden(t, svc.DeletePermission(ctx, "p_read"))
	if len(repo.deleted) != 0 {
		t.Fatalf("org-scoped delete must not persist: %+v", repo.deleted)
	}
	if _, err := svc.CreateRoleExclusion(ctx, "r_tenant", "r_org"); err != nil {
		assertForbidden(t, err)
	}
	if len(repo.exclusions) != 0 {
		t.Fatalf("org-scoped exclusion must not persist: %+v", repo.exclusions)
	}
	assertForbidden(t, svc.DeleteRoleExclusion(ctx, "x_missing"))

	// 同一批操作在租户级权威下必须成功：证明上面的拒绝来自范围，而不是端点
	// 本身不可用。
	wide, wideRepo := permissionFixture(t, &grantScopes{tenantWide: map[string]bool{
		"permission:create": true, "permission:delete": true,
		"role-exclusion:create": true, "role-exclusion:delete": true,
	}})
	if _, err := wide.CreatePermission(ctx, service.PermissionInput{Code: "user:delete", Resource: "user", Action: "delete"}); err != nil {
		t.Fatalf("tenant-wide create permission: %v", err)
	}
	if err := wide.DeletePermission(ctx, "p_read"); err != nil {
		t.Fatalf("tenant-wide delete permission: %v", err)
	}
	if _, err := wide.CreateRoleExclusion(ctx, "r_tenant", "r_org"); err != nil {
		t.Fatalf("tenant-wide create exclusion: %v", err)
	}
	if len(wideRepo.created) != 1 || len(wideRepo.deleted) != 1 || len(wideRepo.exclusions) != 1 {
		t.Fatalf("tenant-wide writes missing: %+v %+v %+v", wideRepo.created, wideRepo.deleted, wideRepo.exclusions)
	}
}

// ADMIN-05 item 3: an operator who holds a permission only inside one
// organization must not be able to attach it to a tenant-scope role, because
// that role is inherited by every organization in the tenant.
func TestPermissionGrantToTenantRoleRequiresTenantWidePermission(t *testing.T) {
	ctx := grantCtx()
	// 角色维护本身是租户级（否则会在 authorizeRoleRoute 处被拒绝），但被授予
	// 的权限只在 org_a 内持有——这正是需要单独判定的情形。
	scopes := &grantScopes{
		tenantWide: map[string]bool{"permission:create": true},
		orgs:       map[string]map[string]bool{"user:read": {"org_a": true}},
	}
	svc, repo := permissionFixture(t, scopes)

	assertForbidden(t, svc.GrantPermission(ctx, "r_tenant", "p_read"))
	if len(repo.granted) != 0 {
		t.Fatalf("rejected grant must not persist: %+v", repo.granted)
	}

	// 组织级角色只在该组织内生效，组织内的持有足够。
	if err := svc.GrantPermission(ctx, "r_org", "p_read"); err != nil {
		t.Fatalf("org-scope role grant must be accepted: %v", err)
	}
	if len(repo.granted) != 1 || repo.granted[0] != "r_org/p_read" {
		t.Fatalf("grant not recorded: %+v", repo.granted)
	}
}

// A permission the caller does not hold at all cannot be granted, no matter
// which role it lands on.
func TestPermissionGrantRequiresCallerToHoldIt(t *testing.T) {
	ctx := grantCtx()
	scopes := &grantScopes{tenantWide: map[string]bool{"permission:create": true}}
	svc, repo := permissionFixture(t, scopes)

	assertForbidden(t, svc.GrantPermission(ctx, "r_org", "p_read"))
	if len(repo.granted) != 0 {
		t.Fatalf("rejected grant must not persist: %+v", repo.granted)
	}
}

// Removing an allow row only takes capability away. Removing a deny row puts
// the explicitly forbidden capability back, so it needs the same authority as
// granting it.
func TestRevokeDenyPermissionRequiresHoldingIt(t *testing.T) {
	ctx := grantCtx()
	scopes := &grantScopes{tenantWide: map[string]bool{"permission:delete": true}}
	svc, repo := permissionFixture(t, scopes)

	// allow 行：无需持有即可收回。
	if err := svc.RevokePermission(ctx, "r_org", "p_read"); err != nil {
		t.Fatalf("revoking an allow permission must not require holding it: %v", err)
	}
	// deny 行：删除等于放开能力，必须持有。
	assertForbidden(t, svc.RevokePermission(ctx, "r_tenant", "p_deny"))
	if len(repo.revoked) != 1 || repo.revoked[0] != "r_org/p_read" {
		t.Fatalf("revoked = %+v", repo.revoked)
	}

	// 持有该 deny 权限的租户级管理员可以删除它。
	scopes.tenantWide["audit:read"] = true
	if err := svc.RevokePermission(ctx, "r_tenant", "p_deny"); err != nil {
		t.Fatalf("deny revoke with tenant-wide authority: %v", err)
	}
}

func TestDeleteDenyPermissionRequiresHoldingIt(t *testing.T) {
	ctx := grantCtx()
	scopes := &grantScopes{tenantWide: map[string]bool{"permission:delete": true}}
	svc, repo := permissionFixture(t, scopes)

	// 删除 allow 权限点只需租户级 permission:delete。
	if err := svc.DeletePermission(ctx, "p_read"); err != nil {
		t.Fatalf("delete allow permission: %v", err)
	}
	// 删除 deny 权限点会向所有引用角色放开对应能力，未持有时必须拒绝。
	assertForbidden(t, svc.DeletePermission(ctx, "p_deny"))
	if len(repo.deleted) != 1 || repo.deleted[0] != "p_read" {
		t.Fatalf("deleted = %+v", repo.deleted)
	}

	// 仅在单个组织内持有也不够：权限点定义是租户级。
	scopes.orgs = map[string]map[string]bool{"audit:read": {"org_a": true}}
	assertForbidden(t, svc.DeletePermission(ctx, "p_deny"))

	// 租户级持有该能力后允许删除。
	scopes.tenantWide["audit:read"] = true
	if err := svc.DeletePermission(ctx, "p_deny"); err != nil {
		t.Fatalf("delete deny permission with tenant-wide authority: %v", err)
	}
}

func TestRoleInheritanceEnforcesPermissionSupersetAndDenyDetach(t *testing.T) {
	ctx := grantCtx()
	scopes := &grantScopes{tenantWide: map[string]bool{
		"role:create": true,
		"role:update": true,
	}}
	svc, repo := permissionFixture(t, scopes)
	repo.permissions["p_app"] = &domain.Permission{ID: "p_app", TenantID: "t1", Code: "app:create", Resource: "app", Action: "create", Effect: "allow"}
	repo.roles["r_parent"] = &domain.Role{ID: "r_parent", TenantID: "t1", Code: "app-admin", ScopeType: domain.ScopeTenant}
	repo.rolePerms["r_parent"] = []domain.RolePermission{{RoleID: "r_parent", PermissionID: "p_app"}}
	repo.roles["r_deny_parent"] = &domain.Role{ID: "r_deny_parent", TenantID: "t1", Code: "audit-denied", ScopeType: domain.ScopeTenant}
	repo.rolePerms["r_deny_parent"] = []domain.RolePermission{{RoleID: "r_deny_parent", PermissionID: "p_deny"}}
	repo.roles["r_child_denied"] = &domain.Role{ID: "r_child_denied", TenantID: "t1", Code: "child-denied", ScopeType: domain.ScopeTenant, ParentID: "r_deny_parent"}

	// CreateRole / UpdateRole 继承高权限父角色：操作者未持有 app:create 必须拒绝。
	_, err := svc.CreateRole(ctx, service.RoleInput{Code: "escalated", ScopeType: domain.ScopeTenant, ParentID: "r_parent"})
	assertForbidden(t, err)
	_, err = svc.UpdateRole(ctx, "r_tenant", service.RoleInput{Code: "tenant-reader", ScopeType: domain.ScopeTenant, ParentID: "r_parent"})
	assertForbidden(t, err)

	// 仅组织内持有 app:create 仍不可挂到租户级子角色。
	scopes.orgs = map[string]map[string]bool{"app:create": {"org_a": true}}
	_, err = svc.CreateRole(ctx, service.RoleInput{Code: "escalated", ScopeType: domain.ScopeTenant, ParentID: "r_parent"})
	assertForbidden(t, err)

	// 租户级持有 app:create 后允许继承。
	scopes.tenantWide["app:create"] = true
	if _, err := svc.CreateRole(ctx, service.RoleInput{Code: "delegated-app", ScopeType: domain.ScopeTenant, ParentID: "r_parent"}); err != nil {
		t.Fatalf("create child role with superset authority: %v", err)
	}

	// UpdateRole 解除携带 deny 规则的父角色：未持有 audit:read 必须拒绝。
	_, err = svc.UpdateRole(ctx, "r_child_denied", service.RoleInput{Code: "child-denied", ScopeType: domain.ScopeTenant, ParentID: ""})
	assertForbidden(t, err)
	scopes.tenantWide["audit:read"] = true
	if _, err := svc.UpdateRole(ctx, "r_child_denied", service.RoleInput{Code: "child-denied", ScopeType: domain.ScopeTenant, ParentID: ""}); err != nil {
		t.Fatalf("detach deny parent with authority: %v", err)
	}
}
