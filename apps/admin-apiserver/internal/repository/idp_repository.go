package repository

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// IdentityProviderRepository 管理租户级外部身份源配置。
type IdentityProviderRepository interface {
	Create(ctx context.Context, provider *domain.IdentityProvider) error
	Get(ctx context.Context, tenantID, key string) (*domain.IdentityProvider, error)
	List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error)
	Update(ctx context.Context, tenantID, key string, name, config, status string) error
	Delete(ctx context.Context, tenantID, key string) error
}

type GormIdentityProviderRepository struct{ store *db.Store }

func NewGormIdentityProviderRepository(store *db.Store) *GormIdentityProviderRepository {
	return &GormIdentityProviderRepository{store: store}
}

func (r *GormIdentityProviderRepository) Create(ctx context.Context, provider *domain.IdentityProvider) error {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, provider.TenantID), r.store)
	if err != nil {
		return err
	}
	return scoped.Create(provider).Error
}

func (r *GormIdentityProviderRepository) Get(ctx context.Context, tenantID, key string) (*domain.IdentityProvider, error) {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), r.store)
	if err != nil {
		return nil, err
	}
	var provider domain.IdentityProvider
	err = scoped.Where(&domain.IdentityProvider{Key: key}).First(&provider).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &provider, err
}

func (r *GormIdentityProviderRepository) List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error) {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), r.store)
	if err != nil {
		return nil, err
	}
	var providers []domain.IdentityProvider
	err = scoped.Order("created_at").Find(&providers).Error
	return providers, err
}

func (r *GormIdentityProviderRepository) Update(ctx context.Context, tenantID, key, name, config, status string) error {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), r.store)
	if err != nil {
		return err
	}
	updates := map[string]any{"updated_at": time.Now().UTC()}
	if name != "" {
		updates["name"] = name
	}
	if config != "" {
		updates["config"] = config
	}
	if status != "" {
		updates["status"] = status
	}
	return scoped.Model(&domain.IdentityProvider{}).Where(&domain.IdentityProvider{Key: key}).Updates(updates).Error
}

func (r *GormIdentityProviderRepository) Delete(ctx context.Context, tenantID, key string) error {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), r.store)
	if err != nil {
		return err
	}
	return scoped.Where(&domain.IdentityProvider{Key: key}).Delete(&domain.IdentityProvider{}).Error
}

var _ IdentityProviderRepository = (*GormIdentityProviderRepository)(nil)
