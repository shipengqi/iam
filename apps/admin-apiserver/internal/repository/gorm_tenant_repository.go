package repository

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// GormTenantRepository 实现 TenantRepository。
// 租户操作是平台级调用，使用 Raw 句柄，禁止走租户过滤。
type GormTenantRepository struct {
	store *db.Store
}

func NewGormTenantRepository(store *db.Store) *GormTenantRepository {
	return &GormTenantRepository{store: store}
}

func (r *GormTenantRepository) raw(ctx context.Context) *gorm.DB {
	// 租户管理属于平台级操作，显式标记以绕过租户过滤守卫。
	return r.store.Raw(domain.WithSystemCall(ctx))
}

func (r *GormTenantRepository) Create(ctx context.Context, t *domain.Tenant) error {
	return r.raw(ctx).Create(t).Error
}

func (r *GormTenantRepository) GetByID(ctx context.Context, id string) (*domain.Tenant, error) {
	var t domain.Tenant
	err := r.raw(ctx).First(&t, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &t, err
}

func (r *GormTenantRepository) GetByCode(ctx context.Context, code string) (*domain.Tenant, error) {
	var t domain.Tenant
	err := r.raw(ctx).First(&t, "code = ?", code).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &t, err
}

func (r *GormTenantRepository) List(ctx context.Context, offset, limit int) ([]domain.Tenant, error) {
	var list []domain.Tenant
	err := r.raw(ctx).Order("created_at DESC").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

func (r *GormTenantRepository) Update(ctx context.Context, t *domain.Tenant) error {
	return r.raw(ctx).Save(t).Error
}

func (r *GormTenantRepository) Delete(ctx context.Context, id string) error {
	return r.raw(ctx).Delete(&domain.Tenant{}, "id = ?", id).Error
}

func (r *GormTenantRepository) ExistsByCode(ctx context.Context, code string) (bool, error) {
	var count int64
	err := r.raw(ctx).Model(&domain.Tenant{}).Where("code = ?", code).Count(&count).Error
	return count > 0, err
}
