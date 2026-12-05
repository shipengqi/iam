package grpcserver

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
)

// GormStateReader 是 StateReader 的生产实现。
// 租户级查询一律经 db.BindTenant + QueryTenant，防止跨租户读取；
// 已有其他租户的 context 会拒绝，声明值不能覆盖。
type GormStateReader struct {
	store       *db.Store
	eligibility domain.AccountEligibilityReader
}

func NewGormStateReader(store *db.Store, eligibility domain.AccountEligibilityReader) *GormStateReader {
	if store == nil || eligibility == nil {
		panic("grpcserver: state reader requires store and eligibility reader")
	}
	return &GormStateReader{store: store, eligibility: eligibility}
}

var _ StateReader = (*GormStateReader)(nil)

func (r *GormStateReader) UserActive(ctx context.Context, tenantID, userID string) (bool, error) {
	if tenantID == "" || userID == "" {
		return false, nil
	}
	return r.eligibility.Eligible(ctx, tenantID, userID)
}

func (r *GormStateReader) UsersActive(ctx context.Context, tenantID string, userIDs []string) (map[string]bool, error) {
	result := make(map[string]bool, len(userIDs))
	for _, id := range userIDs {
		result[id] = false
	}
	if tenantID == "" || len(userIDs) == 0 {
		return result, nil
	}
	return r.eligibility.EligibleBatch(ctx, tenantID, userIDs)
}

func (r *GormStateReader) RolesForUser(ctx context.Context, tenantID, userID string) ([]string, error) {
	if tenantID == "" || userID == "" {
		return nil, nil
	}
	// Store 保证句柄可安全复用：每次链式调用各自 clone Statement，
	// 下面的 user_id 条件不会带进 roles 查询，无需重新获取句柄。
	tenantCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(tenantCtx, r.store)
	if err != nil {
		return nil, err
	}
	var bindings []domain.RoleBinding
	if err := membership.EffectiveBindings(scoped).Where("user_id = ?", userID).Find(&bindings).Error; err != nil {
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
