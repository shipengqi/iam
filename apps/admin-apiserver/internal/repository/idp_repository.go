package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/secret"
	"gorm.io/gorm"
)

// IdentityProviderRepository 管理租户级外部身份源配置。
// Config 的加解密与 JSONB 序列化由实现独占：调用方传入/读出的都是明文 JSON 文本。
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

// encodeIdPConfig 把明文配置转成可写入 jsonb 列的文本：启用加密时为 JSON 字符串
// 字面量形式的密文，未启用时为明文 JSON 本身。两者都必须是合法 JSON，否则 Postgres
// 会以 22P02 拒绝（历史故障：加密后直接写 enc:v1:... 导致创建 IdP 500）。
func encodeIdPConfig(plain string) (string, error) {
	stored, err := secret.EncryptJSON(plain)
	if err != nil {
		return "", err
	}
	if !json.Valid([]byte(stored)) {
		return "", fmt.Errorf("repository: identity provider config is not valid JSON")
	}
	return stored, nil
}

// decodeIdPConfig 还原明文配置；密文（含 JSON 字符串字面量形态）会被解密。
func decodeIdPConfig(stored string) (string, error) {
	return secret.Decrypt(stored)
}

func (r *GormIdentityProviderRepository) Create(ctx context.Context, provider *domain.IdentityProvider) error {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, provider.TenantID), r.store)
	if err != nil {
		return err
	}
	stored, err := encodeIdPConfig(provider.Config)
	if err != nil {
		return err
	}
	record := *provider
	record.Config = stored
	// 只改落库副本，调用方手中的 provider.Config 保持明文。
	return scoped.Create(&record).Error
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
	if err != nil {
		return nil, err
	}
	if provider.Config, err = decodeIdPConfig(provider.Config); err != nil {
		return nil, err
	}
	return &provider, nil
}

func (r *GormIdentityProviderRepository) List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error) {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), r.store)
	if err != nil {
		return nil, err
	}
	var providers []domain.IdentityProvider
	if err := scoped.Order("created_at").Find(&providers).Error; err != nil {
		return nil, err
	}
	for i := range providers {
		if providers[i].Config, err = decodeIdPConfig(providers[i].Config); err != nil {
			return nil, err
		}
	}
	return providers, nil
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
		stored, err := encodeIdPConfig(config)
		if err != nil {
			return err
		}
		updates["config"] = stored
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
