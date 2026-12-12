package repository

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm/clause"
)

func permissionIDs(ids []string) ([]string, error) {
	if len(ids) > 1000 {
		return nil, response.NewAPIError(response.CodeValidation, "permission set is too large", nil)
	}
	result := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, response.NewAPIError(response.CodeValidation, "permission IDs must not be empty", nil)
		}
		result = append(result, id)
	}
	slices.Sort(result)
	return slices.Compact(result), nil
}

// SetRolePermissions owns the authoritative difference, optimistic conflict,
// tenant references and one data/version/outbox commit. The authorization seam
// runs inside that transaction before any change, including no-op retries, and
// sees both halves of the difference: adding a permission and removing one are
// different authorities (removing a deny row widens capability).
func (r *GormRBACRepository) SetRolePermissions(ctx context.Context, tenantID, roleID string, current, target []string, authorize func(context.Context, []string, []string) error) ([]string, int64, error) {
	if _, err := tenantForDeclared(ctx, tenantID); err != nil {
		return nil, 0, err
	}
	if authorize == nil {
		return nil, 0, errors.New("role permission authorization is required")
	}
	current, err := permissionIDs(current)
	if err != nil {
		return nil, 0, err
	}
	target, err = permissionIDs(target)
	if err != nil {
		return nil, 0, err
	}
	input, err := json.Marshal(struct {
		RoleID          string
		Current, Target []string
	}{roleID, current, target})
	if err != nil {
		return nil, 0, err
	}
	result, err := uow.New(r.store).ExecuteWhen(ctx, uow.Request{Action: "role.permissions_set", Affected: []string{roleID}, OperationID: uow.OperationID(ctx), Input: input}, func(txctx context.Context) (bool, json.RawMessage, error) {
		q, err := r.scoped(txctx)
		if err != nil {
			return false, nil, err
		}
		var role domain.Role
		if err := q.Clauses(clause.Locking{Strength: "UPDATE"}).First(&role, "id = ?", roleID).Error; err != nil {
			return false, nil, err
		}
		var stored []domain.RolePermission
		if err := q.Where("role_id = ?", roleID).Find(&stored).Error; err != nil {
			return false, nil, err
		}
		have := make([]string, 0, len(stored))
		for _, entry := range stored {
			have = append(have, entry.PermissionID)
		}
		slices.Sort(have)
		grants := make([]string, 0)
		revokes := make([]string, 0)
		for _, id := range target {
			if !slices.Contains(have, id) {
				grants = append(grants, id)
			}
		}
		for _, id := range have {
			if !slices.Contains(target, id) {
				revokes = append(revokes, id)
			}
		}
		if err := authorize(txctx, grants, revokes); err != nil {
			return false, nil, err
		}
		if len(target) > 0 {
			var count int64
			if err := q.Model(&domain.Permission{}).Where("id IN ?", target).Count(&count).Error; err != nil {
				return false, nil, err
			}
			if count != int64(len(target)) {
				return false, nil, response.NewAPIError(response.CodeValidation, "permission does not belong to the current tenant", nil)
			}
		}
		if slices.Equal(have, target) {
			value, _ := json.Marshal(target)
			return false, value, nil
		}
		if !slices.Equal(have, current) {
			return false, nil, response.NewAPIError(response.CodeConflict, "role permissions changed; reload before saving", nil)
		}
		if len(revokes) > 0 {
			if err := q.Where("role_id = ? AND permission_id IN ?", roleID, revokes).Delete(&domain.RolePermission{}).Error; err != nil {
				return false, nil, err
			}
		}
		if len(grants) > 0 {
			rows := make([]domain.RolePermission, 0, len(grants))
			for _, id := range grants {
				rows = append(rows, domain.RolePermission{TenantID: tenantID, RoleID: roleID, PermissionID: id, CreatedAt: time.Now().UTC()})
			}
			if err := q.Create(&rows).Error; err != nil {
				return false, nil, err
			}
		}
		value, _ := json.Marshal(target)
		return true, value, nil
	})
	if err != nil {
		return nil, 0, err
	}
	var permissions []string
	if err := json.Unmarshal(result.Value, &permissions); err != nil {
		return nil, 0, err
	}
	return permissions, result.Version, nil
}
