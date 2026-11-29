package rolesnapshot

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// GormSource 从 DB 加载全租户的用户→角色映射，供快照一次性构建。
// 与 GormStateReader.RolesForUser 的语义对齐：直接角色（不走继承）、
// 角色用 code、软删角色跳过；但一次查全租户，避免逐用户 N 次查询。
type GormSource struct {
	store *db.Store
}

func NewGormSource(store *db.Store) *GormSource {
	return &GormSource{store: store}
}

var _ Source = (*GormSource)(nil)

func (s *GormSource) LoadTenantRoles(ctx context.Context, tenantID string) (map[string][]string, error) {
	if s == nil || s.store == nil || tenantID == "" {
		return nil, db.ErrTenantContextMissing
	}
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return nil, err
	}

	var bindings []domain.RoleBinding
	if err := scoped.Find(&bindings).Error; err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
		return map[string][]string{}, nil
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
	if err := scoped.Select("id, code").Where("id IN ? AND deleted_at IS NULL", roleIDs).Find(&roles).Error; err != nil {
		return nil, err
	}
	codeByID := make(map[string]string, len(roles))
	for _, role := range roles {
		codeByID[role.ID] = role.Code
	}

	result := make(map[string][]string)
	for _, b := range bindings {
		code, ok := codeByID[b.RoleID]
		if !ok {
			continue // 软删/缺失角色跳过，fail closed
		}
		result[b.UserID] = append(result[b.UserID], code)
	}
	return result, nil
}
