package repository

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/uow"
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
	return uow.New(r.store).Record(ctx, "scim_token.create", []string{token.ID}, func(txctx context.Context) error {
		scoped, err := db.QueryTenant(txctx, r.store)
		if err != nil {
			return err
		}
		return scoped.Create(token).Error
	})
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
	err = scimTokenAuthQuery(handle, hash).First(&token).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &token, err
}

// scimTokenAuthQuery 是「这条 Token 现在仍是有效凭据」的唯一谓词：
// 未撤销、所属租户 active 且未软删除、绑定用户（若有）active 且未软删除。
//
// SCIM 的租户上下文完全来自 Token 本身，认证与准入必须落在同一次查询里：
// 只按 token_hash 命中就放行，会让停用/删除的租户以及被停用用户的 Token
// 继续拥有完整的 SCIM 读写删除权限。绑定用户以 LEFT JOIN 参与，未绑定时
// 该分支恒真；绑定到不存在或跨租户用户时谓词不成立，即 fail-closed。
// 投影固定为 scim_tokens.*：三张表都有 id/created_at 等同名列，SELECT *
// 会让 tenants/users 的值覆盖 Token 自身字段。
func scimTokenAuthQuery(handle *gorm.DB, hash string) *gorm.DB {
	return handle.
		Select("scim_tokens.*").
		Table("scim_tokens").
		Joins("JOIN tenants ON tenants.id = scim_tokens.tenant_id").
		Joins("LEFT JOIN users ON users.id = scim_tokens.user_id AND users.tenant_id = scim_tokens.tenant_id").
		Where("scim_tokens.token_hash = ? AND scim_tokens.revoked_at IS NULL", hash).
		Where("tenants.status = ? AND tenants.deleted_at IS NULL", domain.AccountActive).
		Where("(scim_tokens.user_id IS NULL OR scim_tokens.user_id = '' OR (users.status = ? AND users.deleted_at IS NULL))", domain.AccountActive)
}

func (r *GormSCIMTokenRepository) List(ctx context.Context) ([]domain.SCIMToken, error) {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var tokens []domain.SCIMToken
	err = scoped.Where("revoked_at IS NULL").Limit(ListCap).Find(&tokens).Error
	return tokens, err
}

func (r *GormSCIMTokenRepository) Revoke(ctx context.Context, id string) error {
	return uow.New(r.store).Record(ctx, "scim_token.revoke", []string{id}, func(txctx context.Context) error {
		scoped, err := db.QueryTenant(txctx, r.store)
		if err != nil {
			return err
		}
		res := scoped.Model(&domain.SCIMToken{}).Where("id = ? AND revoked_at IS NULL", id).
			Update("revoked_at", time.Now().UTC())
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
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
