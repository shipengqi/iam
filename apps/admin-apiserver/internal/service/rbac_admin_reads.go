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
// exposed the whole tenant. Tenant-wide callers keep the repository's native
// pagination; organization-scoped callers are filtered here before paging so
// `total` describes only what the caller may actually see.

func (s *RBACAdminService) ListRoles(ctx context.Context, q string, offset, limit int) ([]domain.Role, int64, error) {
	scope, err := s.resolveRouteScope(ctx, "listRoles")
	if err != nil {
		return nil, 0, err
	}
	if scope.TenantWide {
		return s.repo.ListRoles(ctx, q, offset, limit)
	}
	all, _, err := s.repo.ListRoles(ctx, q, 0, -1)
	if err != nil {
		return nil, 0, err
	}
	visible := make([]domain.Role, 0, len(all))
	for _, role := range all {
		if roleVisibleToScope(role.ScopeType, role.OrgID, scope) {
			visible = append(visible, role)
		}
	}
	return pageOf(visible, offset, limit), int64(len(visible)), nil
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
	all, err := s.repo.ListBindings(ctx, userID)
	if err != nil {
		return nil, err
	}
	if scope.TenantWide {
		return all, nil
	}
	visible := make([]domain.RoleBinding, 0, len(all))
	for _, binding := range all {
		if bindingVisibleToScope(binding, scope) {
			visible = append(visible, binding)
		}
	}
	return visible, nil
}

func (s *RBACAdminService) ListBindingsPage(ctx context.Context, userID, roleID, q string, offset, limit int) ([]domain.RoleBinding, int64, error) {
	scope, err := s.resolveRouteScope(ctx, "listBindings")
	if err != nil {
		return nil, 0, err
	}
	if scope.TenantWide {
		return s.repo.ListBindingsPage(ctx, userID, roleID, q, offset, limit)
	}
	all, _, err := s.repo.ListBindingsPage(ctx, userID, roleID, q, 0, -1)
	if err != nil {
		return nil, 0, err
	}
	visible := make([]domain.RoleBinding, 0, len(all))
	for _, binding := range all {
		if bindingVisibleToScope(binding, scope) {
			visible = append(visible, binding)
		}
	}
	return pageOf(visible, offset, limit), int64(len(visible)), nil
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

func roleVisibleToScope(scopeType, orgID string, scope datascope.Scope) bool {
	if scope.TenantWide {
		return true
	}
	if scopeType == domain.ScopeTenant || strings.TrimSpace(orgID) == "" {
		return false
	}
	return scope.Covers(orgID, false)
}

func bindingVisibleToScope(binding domain.RoleBinding, scope datascope.Scope) bool {
	return scope.Covers(binding.OrgID, binding.Inherit)
}

// pageOf applies the handler's offset/limit after scoping. An empty result is
// always a non-nil slice so JSON responses carry [] instead of null.
func pageOf[T any](rows []T, offset, limit int) []T {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || offset >= len(rows) {
		return []T{}
	}
	end := offset + limit
	if end > len(rows) {
		end = len(rows)
	}
	return rows[offset:end]
}
