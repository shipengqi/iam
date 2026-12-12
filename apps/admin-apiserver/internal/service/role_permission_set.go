package service

import (
	"context"

	"github.com/iam-platform/iam/packages/go/platform/db"
)

type RolePermissionsInput struct {
	CurrentPermissionIDs []string `json:"current_permission_ids"`
	PermissionIDs        []string `json:"permission_ids"`
}

type RolePermissionsResult struct {
	PermissionIDs []string `json:"permission_ids"`
	PolicyVersion int64    `json:"policy_version"`
}

// SetRolePermissions is the target-set interface. Callers do not coordinate
// individual grants/revokes or interpret partial writes.
func (s *RBACAdminService) SetRolePermissions(ctx context.Context, roleID string, in RolePermissionsInput) (RolePermissionsResult, error) {
	if in.CurrentPermissionIDs == nil || in.PermissionIDs == nil {
		return RolePermissionsResult{}, errValidation("current_permission_ids and permission_ids are required")
	}
	tid, err := db.ResolveTenant(ctx)
	if err != nil {
		return RolePermissionsResult{}, err
	}
	if err := s.authorizeRoleRoute(ctx, "setRolePermissions"); err != nil {
		return RolePermissionsResult{}, err
	}
	permissions, version, err := s.repo.SetRolePermissions(ctx, tid, roleID, in.CurrentPermissionIDs, in.PermissionIDs, func(txctx context.Context, grants, revokes []string) error {
		if err := s.authorizeRoleRoute(txctx, "setRolePermissions"); err != nil {
			return err
		}
		for _, id := range grants {
			if err := s.authorizePermissionGrant(txctx, roleID, id); err != nil {
				return err
			}
		}
		for _, id := range revokes {
			if err := s.authorizePermissionRevoke(txctx, roleID, id); err != nil {
				return err
			}
		}
		return nil
	})
	return RolePermissionsResult{PermissionIDs: permissions, PolicyVersion: version}, err
}
