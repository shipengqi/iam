package repository

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// GormTenantRepository 实现 TenantRepository。
// 租户管理属于平台级操作：统一经 System("tenant-management") 豁免，原因可审计。
type GormTenantRepository struct {
	store *db.Store
}

func NewGormTenantRepository(store *db.Store) *GormTenantRepository {
	return &GormTenantRepository{store: store}
}

func (r *GormTenantRepository) handle(ctx context.Context) (*gorm.DB, error) {
	spec, err := db.System("tenant-management")
	if err != nil {
		return nil, err
	}
	return r.store.Query(ctx, spec)
}

func (r *GormTenantRepository) Create(ctx context.Context, t *domain.Tenant) error {
	handle, err := r.handle(ctx)
	if err != nil {
		return err
	}
	return handle.Create(t).Error
}

func (r *GormTenantRepository) GetByID(ctx context.Context, id string) (*domain.Tenant, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return nil, err
	}
	var t domain.Tenant
	err = handle.First(&t, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &t, err
}

func (r *GormTenantRepository) GetByCode(ctx context.Context, code string) (*domain.Tenant, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return nil, err
	}
	var t domain.Tenant
	err = handle.First(&t, "code = ?", code).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &t, err
}

func (r *GormTenantRepository) List(ctx context.Context, offset, limit int) ([]domain.Tenant, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return nil, err
	}
	var list []domain.Tenant
	err = handle.Order("created_at DESC").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

func (r *GormTenantRepository) Update(ctx context.Context, t *domain.Tenant) error {
	handle, err := r.handle(ctx)
	if err != nil {
		return err
	}
	return handle.Save(t).Error
}

func (r *GormTenantRepository) Delete(ctx context.Context, id string) error {
	handle, err := r.handle(ctx)
	if err != nil {
		return err
	}
	return handle.Delete(&domain.Tenant{}, "id = ?", id).Error
}

func (r *GormTenantRepository) ExistsByCode(ctx context.Context, code string) (bool, error) {
	handle, err := r.handle(ctx)
	if err != nil {
		return false, err
	}
	var count int64
	err = handle.Model(&domain.Tenant{}).Where("code = ?", code).Count(&count).Error
	return count > 0, err
}
