package repository

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// SCIMTokenRepository 保存 SCIM Bearer Token 的哈希与元数据。
type SCIMTokenRepository interface {
	Create(ctx context.Context, token *domain.SCIMToken) error
	GetByHash(ctx context.Context, hash string) (*domain.SCIMToken, error)
	List(ctx context.Context) ([]domain.SCIMToken, error)
	Revoke(ctx context.Context, id string) error
	Touch(ctx context.Context, id string) error
}

type GormSCIMTokenRepository struct{ store *db.Store }

func NewGormSCIMTokenRepository(store *db.Store) *GormSCIMTokenRepository {
	return &GormSCIMTokenRepository{store: store}
}

func (r *GormSCIMTokenRepository) Create(ctx context.Context, token *domain.SCIMToken) error {
	if _, err := tenantForDeclared(ctx, token.TenantID); err != nil {
		return err
	}
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	return scoped.Create(token).Error
}

// GetByHash：此时租户尚未从 Token 解析出来，必须跨租户按哈希查找，
// 是 db.System 豁免的合法场景；查到记录后由调用方把 record.TenantID 写入 ctx。
func (r *GormSCIMTokenRepository) GetByHash(ctx context.Context, hash string) (*domain.SCIMToken, error) {
	spec, err := db.System("scim-token-auth")
	if err != nil {
		return nil, err
	}
	handle, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	var token domain.SCIMToken
	err = handle.Where("token_hash = ? AND revoked_at IS NULL", hash).First(&token).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &token, err
}

func (r *GormSCIMTokenRepository) List(ctx context.Context) ([]domain.SCIMToken, error) {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var tokens []domain.SCIMToken
	err = scoped.Where("revoked_at IS NULL").Find(&tokens).Error
	return tokens, err
}

func (r *GormSCIMTokenRepository) Revoke(ctx context.Context, id string) error {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	return scoped.Model(&domain.SCIMToken{}).Where("id = ?", id).
		Update("revoked_at", time.Now().UTC()).Error
}

func (r *GormSCIMTokenRepository) Touch(ctx context.Context, id string) error {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	return scoped.Model(&domain.SCIMToken{}).Where("id = ?", id).
		Update("last_used_at", time.Now().UTC()).Error
}

var _ SCIMTokenRepository = (*GormSCIMTokenRepository)(nil)
