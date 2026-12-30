package usecase

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"gorm.io/gorm"
)

// GormUserStore 是 UserReader + UserWriter 的 GORM 实现。
// 所有查询经 Store.Scoped 注入 tenant_id，防止跨租户读取。
type GormUserStore struct{ store *db.Store }

func NewGormUserStore(store *db.Store) *GormUserStore {
	return &GormUserStore{store: store}
}

func (s *GormUserStore) GetByID(ctx context.Context, id string) (*domain.User, error) {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var u domain.User
	err = scoped.First(&u, "id = ?", id).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrUserNotFound
	}
	return &u, err
}

// GetByIDs 一次取回多个用户，供锁状态批量读使用：按用户逐个 GetByID 会让
// 一次管理面读退化成 N 次往返。租户由 ctx 注入，查不到或属于其他租户的 id
// 不出现在返回 map 中，由调用方按 fail-closed 处理。
func (s *GormUserStore) GetByIDs(ctx context.Context, ids []string) (map[string]*domain.User, error) {
	out := make(map[string]*domain.User, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var users []domain.User
	if err := scoped.Where("id IN ?", ids).Find(&users).Error; err != nil {
		return nil, err
	}
	for i := range users {
		out[users[i].ID] = &users[i]
	}
	return out, nil
}

func (s *GormUserStore) getBy(ctx context.Context, field, value string) (*domain.User, error) {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return nil, err
	}
	var u domain.User
	// field 由内部固定传入，不接受用户输入。
	err = scoped.Where(field+" = ? AND deleted_at IS NULL", value).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrUserNotFound
	}
	return &u, err
}

func (s *GormUserStore) GetByPhone(ctx context.Context, v string) (*domain.User, error) {
	return s.getBy(ctx, "phone", v)
}
func (s *GormUserStore) GetByEmail(ctx context.Context, v string) (*domain.User, error) {
	return s.getBy(ctx, "email", v)
}
func (s *GormUserStore) GetByUsername(ctx context.Context, v string) (*domain.User, error) {
	return s.getBy(ctx, "username", v)
}
func (s *GormUserStore) existsBy(ctx context.Context, field, value string) (bool, error) {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return false, err
	}
	var count int64
	err = scoped.Model(&domain.User{}).Where(field+" = ? AND deleted_at IS NULL", value).Count(&count).Error
	return count > 0, err
}
func (s *GormUserStore) ExistsByPhone(ctx context.Context, v string) (bool, error) {
	return s.existsBy(ctx, "phone", v)
}
func (s *GormUserStore) ExistsByEmail(ctx context.Context, v string) (bool, error) {
	return s.existsBy(ctx, "email", v)
}
func (s *GormUserStore) Create(ctx context.Context, u *domain.User) error {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return err
	}
	return scoped.Create(u).Error
}

// UpgradePasswordHash 在密码登录验证通过后透明升级旧算法/低强度哈希。
// 使用 previousHash 做 CAS，且**不递增 credential_version**（密码本身未变化，
// 升级哈希不应导致该用户其它设备的有效会话失效）。
func (s *GormUserStore) UpgradePasswordHash(ctx context.Context, tenantID, userID, previousHash, newHash string) error {
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	scoped, err := db.QueryTenant(bound, s.store)
	if err != nil {
		return err
	}
	return scoped.Model(&domain.User{}).
		Where("id = ? AND password_hash = ? AND deleted_at IS NULL", userID, previousHash).
		Update("password_hash", newHash).Error
}

// UpdatePasswordHash 更新登录口令哈希（找回密码流程使用）。
// 经 Store.Scoped 注入租户条件，句柄的 Statement 隔离由 Store 保证。
// 同步递增 version：这条路径不经过 admin 的 UserService，若不递增，管理端
// 读到的旧版本仍会通过 CAS，改密与资料修改的并发覆盖就检测不到。
func (s *GormUserStore) UpdatePasswordHash(ctx context.Context, tenantID, userID, passwordHash string) error {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return err
	}
	result := scoped.Model(&domain.User{}).Where("id = ? AND deleted_at IS NULL", userID).
		Updates(map[string]any{
			"password_hash":      passwordHash,
			"version":            gorm.Expr("version + 1"),
			"credential_version": gorm.Expr("credential_version + 1"),
		})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return ErrUserNotFound
	}
	return nil
}

// UpdatePasswordWithHistory 在一次租户事务里写入新哈希并归档旧哈希。
// 任一步失败都回滚，避免出现「密码已改但历史丢失」的不一致状态。
func (s *GormUserStore) UpdatePasswordWithHistory(ctx context.Context, tenantID, userID, previousHash, newHash string, historyCount int) error {
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	history := passwordhistory.NewGormStore(s.store)
	return s.store.Within(bound, nil, func(txctx context.Context) error {
		scoped, err := db.QueryTenant(txctx, s.store)
		if err != nil {
			return err
		}
		result := scoped.Model(&domain.User{}).Where("id = ? AND deleted_at IS NULL", userID).
			Updates(map[string]any{
				"password_hash":      newHash,
				"version":            gorm.Expr("version + 1"),
				"credential_version": gorm.Expr("credential_version + 1"),
			})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrUserNotFound
		}
		return history.Append(txctx, tenantID, userID, previousHash,
			passwordhistory.AlgorithmOf(previousHash), historyCount)
	})
}

// UpdateEmailVerified 在邮箱仍匹配验证令牌绑定的地址且尚未验证时标记已验证。
// 条件更新避免并发改绑后把新邮箱误标为已验证；未命中返回
// ErrEmailVerificationConflict。只更新 email_verified_at / version，不动
// credential_version：验证是资料事实，不构成凭据代际变化，也不应把用户已有
// 的会话登出。
func (s *GormUserStore) UpdateEmailVerified(ctx context.Context, tenantID, userID, email string) error {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	result := scoped.Model(&domain.User{}).
		Where("id = ? AND deleted_at IS NULL AND LOWER(email) = ? AND email_verified_at IS NULL",
			userID, strings.ToLower(strings.TrimSpace(email))).
		Updates(map[string]any{
			"email_verified_at": now,
			"version":           gorm.Expr("version + 1"),
		})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return ErrEmailVerificationConflict
	}
	return nil
}

// RecordLogin 只更新 last_login_at。它是认证链路产生的展示/审计事实：
// 不递增 version（不干扰 admin 的资料编辑 CAS），也不动 credential_version
// （不把用户已有会话登出）。租户由 ctx 注入，不接收调用方自报的目标。
func (s *GormUserStore) RecordLogin(ctx context.Context, _ string, userID string, at time.Time) error {
	scoped, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return err
	}
	result := scoped.Model(&domain.User{}).Where("id = ? AND deleted_at IS NULL", userID).
		Updates(map[string]any{"last_login_at": at.UTC()})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return ErrUserNotFound
	}
	return nil
}

var (
	_ UserReader = (*GormUserStore)(nil)
	_ UserWriter = (*GormUserStore)(nil)
)
