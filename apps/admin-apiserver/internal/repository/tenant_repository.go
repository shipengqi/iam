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
	// Update commits data, any changed authority version and durable event together.
	Update(ctx context.Context, t *domain.Tenant) error
	Delete(ctx context.Context, id string) error
	ExistsByCode(ctx context.Context, code string) (bool, error)
	ExistsByDomain(ctx context.Context, tenantDomain string, excludeID string) (bool, error)
}
