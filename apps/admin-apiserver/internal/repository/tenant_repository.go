package repository

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
)

// TenantRepository 管理租户。租户是平台级实体，不受 tenant_id 过滤约束。
type TenantRepository interface {
	Create(ctx context.Context, t *domain.Tenant) error
	GetByID(ctx context.Context, id string) (*domain.Tenant, error)
	GetByCode(ctx context.Context, code string) (*domain.Tenant, error)
	List(ctx context.Context, offset, limit int) ([]domain.Tenant, error)
	Update(ctx context.Context, t *domain.Tenant) error
	Delete(ctx context.Context, id string) error
	ExistsByCode(ctx context.Context, code string) (bool, error)
	// BumpPolicyVersion 原子递增租户策略版本，返回递增后的值。
	// 组织/角色/权限/ABAC 策略变更时调用，供各 auth 实例做版本对账。
	BumpPolicyVersion(ctx context.Context, tenantID string) (int64, error)
}
