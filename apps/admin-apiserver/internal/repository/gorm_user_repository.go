package repository

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

type GormUserRepository struct{ store *db.Store }

func NewGormUserRepository(store *db.Store) *GormUserRepository {
	return &GormUserRepository{store: store}
}

func (r *GormUserRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormUserRepository) Create(ctx context.Context, u *domain.User) error {
	if _, err := tenantForDeclared(ctx, u.TenantID); err != nil {
		return err
	}
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return s.Create(u).Error
}

func (r *GormUserRepository) GetByID(ctx context.Context, id string) (*domain.User, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var u domain.User
	err = s.First(&u, "id = ?", id).Error
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (r *GormUserRepository) getByField(ctx context.Context, field, value string) (*domain.User, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var u domain.User
	// field 由内部调用方传入固定列名（phone/email/username），不接受用户输入。
	err = s.Where(field+" = ?", value).First(&u).Error
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (r *GormUserRepository) GetByPhone(ctx context.Context, phone string) (*domain.User, error) {
	return r.getByField(ctx, "phone", phone)
}
func (r *GormUserRepository) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	return r.getByField(ctx, "email", email)
}
func (r *GormUserRepository) GetByUsername(ctx context.Context, username string) (*domain.User, error) {
	return r.getByField(ctx, "username", username)
}

func (r *GormUserRepository) List(ctx context.Context, offset, limit int) ([]domain.User, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var list []domain.User
	err = s.Order("created_at DESC").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

func (r *GormUserRepository) ListByOrg(ctx context.Context, orgID string, offset, limit int) ([]domain.User, error) {
	// JOIN user_orgs 后两表都有 tenant_id：表限定由 TenantOf 从结构上生成，
	// 不再由调用方手写，从根本上消除 HANDOFF §292 的歧义复发点。
	spec, err := db.TenantOf(ctx, "users")
	if err != nil {
		return nil, err
	}
	s, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	var list []domain.User
	err = s.Joins("JOIN user_orgs ON user_orgs.user_id = users.id AND user_orgs.tenant_id = users.tenant_id").
		Where("user_orgs.org_id = ?", orgID).
		Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

// Update 只写本仓储拥有的可变列，并对 id/tenant_id/软删做显式限定。
//
// users 表没有 version 列（版本只存在于 scim_user_ext），因此这里无法做 CAS；
// 取舍是：用字段级 Updates(map) 取代整体 Save，消除两类丢更新——
//  1. Save 会按主键 upsert：主键不存在时凭空 INSERT 一条记录；
//  2. Save 会把结构体里的 id / tenant_id / created_at 一并写回，stale 实体可改租户、
//     重置创建时间，零值还覆盖真实数据。
//
// 同一行不同列的并发通过 version CAS 消除：WHERE version = ? 未命中即返回 409
// （ErrVersionConflict），调用方必须重读后重试；u.Version 在成功后递增，便于
// 连续写用同一实体的最新值。显式 map 保留零值写入（如清空 avatar_url、
// locked_until=nil），不受 GORM Updates(struct) 跳过零值的影响。
func (r *GormUserRepository) Update(ctx context.Context, u *domain.User) error {
	if _, err := tenantForDeclared(ctx, u.TenantID); err != nil {
		return err
	}
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	res := s.Model(&domain.User{}).
		Where("id = ? AND deleted_at IS NULL AND version = ?", u.ID, u.Version).
		Updates(map[string]any{
			"username":           u.Username,
			"phone":              u.Phone,
			"email":              u.Email,
			"password_hash":      u.PasswordHash,
			"display_name":       u.DisplayName,
			"avatar_url":         u.AvatarURL,
			"title":              u.Title,
			"user_type":          u.UserType,
			"preferred_language": u.PreferredLanguage,
			"locale":             u.Locale,
			"timezone":           u.Timezone,
			"status":             u.Status,
			"mfa_enabled":        u.MFAEnabled,
			"failed_count":       u.FailedCount,
			"locked_until":       u.LockedUntil,
			"last_login_at":      u.LastLoginAt,
			"updated_at":         u.UpdatedAt,
			"version":            gorm.Expr("version + 1"),
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		// 区分「行不存在」与「版本陈旧」——后者必须返回 409 让调用方重读重试。
		// 注意 version + 1 永远改变行，所以 MySQL 的「值未变化返回 0」在这里不成立。
		var count int64
		if err := s.Model(&domain.User{}).Where("id = ? AND deleted_at IS NULL", u.ID).Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			return ErrNotFound
		}
		return versionConflictError()
	}
	u.Version++
	return nil
}

func (r *GormUserRepository) Delete(ctx context.Context, id string) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	// 软删除：GORM 的 DeletedAt 字段自动转为 UPDATE deleted_at。
	return s.Delete(&domain.User{}, "id = ?", id).Error
}

func (r *GormUserRepository) existsByField(ctx context.Context, field, value string) (bool, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return false, err
	}
	var count int64
	err = s.Model(&domain.User{}).Where(field+" = ? AND deleted_at IS NULL", value).Count(&count).Error
	return count > 0, err
}

func (r *GormUserRepository) ExistsByPhone(ctx context.Context, phone string) (bool, error) {
	return r.existsByField(ctx, "phone", phone)
}
func (r *GormUserRepository) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	return r.existsByField(ctx, "email", email)
}
func (r *GormUserRepository) ExistsByUsername(ctx context.Context, username string) (bool, error) {
	return r.existsByField(ctx, "username", username)
}

func (r *GormUserRepository) SetOrgs(ctx context.Context, userID string, bindings []domain.UserOrg) error {
	s, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return s.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("user_id = ?", userID).Delete(&domain.UserOrg{}).Error; err != nil {
			return err
		}
		if len(bindings) == 0 {
			return nil
		}
		return tx.Create(&bindings).Error
	})
}

func (r *GormUserRepository) GetOrgs(ctx context.Context, userID string) ([]domain.UserOrg, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var list []domain.UserOrg
	err = s.Where("user_id = ?", userID).Find(&list).Error
	return list, err
}

var _ UserRepository = (*GormUserRepository)(nil)
