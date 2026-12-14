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

func (s *RBACAdminService) ListRoles(ctx context.Context, q string, offset, limit int) ([]domain.Role, int64, error) {
	scope, err := s.resolveRouteScope(ctx, "listRoles")
	if err != nil {
		return nil, 0, err
	}
	return s.repo.ListRoles(ctx, q, scope, offset, limit)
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
