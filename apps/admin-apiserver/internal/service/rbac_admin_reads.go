package service

import (
	"context"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// The read half of RBACAdminService is the single place that turns a caller's
// organization scope into observable rows. Previously these methods were
// pure pass-throughs: every write was scope-checked, while list/read handlers
// exposed the whole tenant. The resolved scope is now pushed down into the
// repository, so COUNT and LIMIT describe only what the caller may actually
// see instead of scanning the tenant and filtering in memory.

func (s *RBACAdminService) ListRoles(ctx context.Context, q string, offset, limit int, orgID string) ([]domain.Role, int64, error) {
	scope, err := s.resolveRouteScope(ctx, "listRoles")
	if err != nil {
		return nil, 0, err
	}
	roles, total, err := s.repo.ListRoles(ctx, q, scope, offset, limit, strings.TrimSpace(orgID))
	if err != nil || len(roles) == 0 {
		return roles, total, err
	}
	byRole, err := s.rolePermissionIDs(ctx, roles)
	if err != nil {
		return nil, 0, err
	}
	for i := range roles {
		ids := byRole[roles[i].ID]
		if ids == nil {
			ids = []string{}
		}
		roles[i].PermissionIDs = ids
	}
	return roles, total, nil
}

// rolePermissionBatchRepository is implemented by repositories that can read
// role-permission links for a whole page in one query. The optional assertion
// keeps narrower test repositories working while production uses the batch.
type rolePermissionBatchRepository interface {
	ListRolePermissionIDsByRoles(ctx context.Context, roleIDs []string) (map[string][]string, error)
}

func (s *RBACAdminService) rolePermissionIDs(ctx context.Context, roles []domain.Role) (map[string][]string, error) {
	roleIDs := make([]string, 0, len(roles))
	for i := range roles {
		roleIDs = append(roleIDs, roles[i].ID)
	}
	if batch, ok := s.repo.(rolePermissionBatchRepository); ok {
		return batch.ListRolePermissionIDsByRoles(ctx, roleIDs)
	}
	out := make(map[string][]string, len(roleIDs))
	for _, roleID := range roleIDs {
		rows, err := s.repo.ListRolePermissions(ctx, roleID)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(rows))
		for _, row := range rows {
			ids = append(ids, row.PermissionID)
		}
		out[roleID] = ids
	}
	return out, nil
}

func (s *RBACAdminService) ListPermissions(ctx context.Context, q string, offset, limit int) ([]domain.Permission, int64, error) {
	scope, err := s.resolveRouteScope(ctx, "listPermissions")
	if err != nil {
		return nil, 0, err
	}
	// Permission definitions have no organization column; without tenant-wide
	// read authority there is no row that can be honestly returned.
	if !scope.TenantWide {
		return []domain.Permission{}, 0, nil
	}
	return s.repo.ListPermissions(ctx, q, offset, limit)
}

func (s *RBACAdminService) ListBindings(ctx context.Context, userID string) ([]domain.RoleBinding, error) {
	scope, err := s.resolveRouteScope(ctx, "listBindings")
	if err != nil {
		return nil, err
	}
	return s.repo.ListBindings(ctx, userID, scope)
}

func (s *RBACAdminService) ListBindingsPage(ctx context.Context, userID, roleID, q string, offset, limit int) ([]domain.RoleBinding, int64, error) {
	scope, err := s.resolveRouteScope(ctx, "listBindings")
	if err != nil {
		return nil, 0, err
	}
	return s.repo.ListBindingsPage(ctx, userID, roleID, q, scope, offset, limit)
}

func (s *RBACAdminService) ListRolePermissions(ctx context.Context, roleID string) ([]domain.RolePermission, error) {
	scope, err := s.resolveRouteScope(ctx, "listRolePermissions")
	if err != nil {
		return nil, err
	}
	role, err := s.repo.GetRole(ctx, roleID)
	if err != nil {
		return nil, err
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	if role.TenantID != tenantID || !roleVisibleToScope(role.ScopeType, role.OrgID, scope) {
		return []domain.RolePermission{}, nil
	}
	return s.repo.ListRolePermissions(ctx, roleID)
}

// roleVisibleToScope is the single-row rule behind ListRolePermissions: a role
// definition is observable when it is not tenant-scoped and its organization is
// inside the caller's scope. Collection reads express the same rule in SQL.
func roleVisibleToScope(scopeType, orgID string, scope datascope.Scope) bool {
	if scope.TenantWide {
		return true
	}
	if scopeType == domain.ScopeTenant || strings.TrimSpace(orgID) == "" {
		return false
	}
	return scope.Covers(orgID, false)
}
