package grpcserver

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

const userStatusActive = "active"

// GormStateReader 是 StateReader 的生产实现。
// 租户级查询一律经 Store.Scoped，防止跨租户读取；仅 tenants 表走系统上下文。
type GormStateReader struct {
	store *db.Store
}

func NewGormStateReader(store *db.Store) *GormStateReader {
	return &GormStateReader{store: store}
}

var _ StateReader = (*GormStateReader)(nil)

func (r *GormStateReader) PolicyVersion(ctx context.Context, tenantID string) (int64, error) {
	if r.store == nil || tenantID == "" {
		return 0, errors.New("grpcserver: tenant id is required")
	}
	spec, err := db.System("policy-version")
	if err != nil {
		return 0, err
	}
	handle, err := r.store.Query(ctx, spec)
	if err != nil {
		return 0, err
	}
	var version int64
	if err := handle.Model(&domain.Tenant{}).
		Where("id = ? AND deleted_at IS NULL", tenantID).
		Pluck("policy_version", &version).Error; err != nil {
		return 0, err
	}
	if version == 0 {
		return 1, nil // 与 domain.DefaultTenantConfig 保持一致
	}
	return version, nil
}

func (r *GormStateReader) UserActive(ctx context.Context, tenantID, userID string) (bool, error) {
	if r.store == nil || tenantID == "" || userID == "" {
		return false, nil
	}
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), r.store)
	if err != nil {
		return false, err
	}
	var count int64
	err = scoped.Model(&domain.User{}).
		Where("id = ? AND status = ? AND deleted_at IS NULL", userID, userStatusActive).
		Count(&count).Error
	return count > 0, err
}

func (r *GormStateReader) UsersActive(ctx context.Context, tenantID string, userIDs []string) (map[string]bool, error) {
	result := make(map[string]bool, len(userIDs))
	for _, id := range userIDs {
		result[id] = false
	}
	if r.store == nil || tenantID == "" || len(userIDs) == 0 {
		return result, nil
	}
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), r.store)
	if err != nil {
		return result, err
	}
	var users []domain.User
	if err := scoped.Select("id").
		Where("id IN ? AND status = ? AND deleted_at IS NULL", userIDs, userStatusActive).
		Find(&users).Error; err != nil {
		return result, err
	}
	for _, u := range users {
		result[u.ID] = true
	}
	return result, nil
}

func (r *GormStateReader) RolesForUser(ctx context.Context, tenantID, userID string) ([]string, error) {
	if r.store == nil || tenantID == "" || userID == "" {
		return nil, nil
	}
	// Store 保证句柄可安全复用：每次链式调用各自 clone Statement，
	// 下面的 user_id 条件不会带进 roles 查询，无需重新获取句柄。
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), r.store)
	if err != nil {
		return nil, err
	}
	var bindings []domain.RoleBinding
	if err := scoped.Where("user_id = ?", userID).Find(&bindings).Error; err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
		return []string{}, nil
	}
	roleIDs := make([]string, 0, len(bindings))
	seen := map[string]bool{}
	for _, b := range bindings {
		if !seen[b.RoleID] {
			seen[b.RoleID] = true
			roleIDs = append(roleIDs, b.RoleID)
		}
	}
	var roles []domain.Role
	if err := scoped.Select("code").Where("id IN ? AND deleted_at IS NULL", roleIDs).Find(&roles).Error; err != nil {
		return nil, err
	}
	codes := make([]string, 0, len(roles))
	for _, role := range roles {
		codes = append(codes, role.Code)
	}
	return codes, nil
}

