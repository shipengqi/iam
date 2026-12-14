package repository

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/domain/credentialgeneration"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type GormUserRepository struct{ store *db.Store }

func NewGormUserRepository(store *db.Store) *GormUserRepository {
	return &GormUserRepository{store: store}
}

func (r *GormUserRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

// userAction lets the caller name the business change; a direct repository
// call without that context still gets a stable domain action.
func userAction(ctx context.Context, fallback string) string {
	if action := uow.Action(ctx); action != "" {
		return action
	}
	return fallback
}

func (r *GormUserRepository) Create(ctx context.Context, u *domain.User) error {
	if _, err := tenantForDeclared(ctx, u.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Record(ctx, userAction(ctx, "user.create"), []string{u.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		return duplicateError(s.Create(u).Error)
	})
}

// CreateWithOrgs 是 E1 建号+分配的唯一提交边界：账号、组织校验、成员行、
// 权威版本与 outbox 在同一主库事务内完成；失败回滚，不留半成品账号。
func (r *GormUserRepository) CreateWithOrgs(ctx context.Context, u *domain.User,
	bindings []domain.UserOrg, input json.RawMessage) (*domain.User, error) {
	if _, err := tenantForDeclared(ctx, u.TenantID); err != nil {
		return nil, err
	}
	if len(input) == 0 {
		input = json.RawMessage("{}")
	}
	affected := []string{u.ID}
	for _, b := range bindings {
		affected = append(affected, b.OrgID)
	}
	result, err := uow.New(r.store).Execute(ctx, uow.Request{
		Action:      "user.create_with_orgs",
		Affected:    affected,
		OperationID: uow.OperationID(ctx),
		Input:       input,
	}, func(txctx context.Context) (json.RawMessage, error) {
		s, err := r.scoped(txctx)
		if err != nil {
			return nil, err
		}
		if err := duplicateError(s.Create(u).Error); err != nil {
			return nil, err
		}
		if len(bindings) > 0 {
			// 组织存在性与生命周期在事务内复核；嵌套 UoW 走同一事务的 savepoint，
			// 不允许「先建号、后 404」的分离状态。
			if err := membership.New(r.store).Replace(txctx, u.ID, bindings); err != nil {
				return nil, err
			}
		}
		stored, err := r.GetByID(txctx, u.ID)
		if err != nil {
			return nil, err
		}
		// domain.User 的 version/credential_version 是 json:"-"；收据只存 ID，
		// 完整实体在提交后从权威库重读，避免 SCIM ETag 拿到零值。
		*u = *stored
		return json.Marshal(struct {
			ID string `json:"id"`
		}{u.ID})
	})
	if err != nil {
		return nil, err
	}
	var receipt struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(result.Value, &receipt); err != nil || receipt.ID == "" {
		if err == nil {
			err = errors.New("user.create_with_orgs: empty operation receipt")
		}
		return nil, err
	}
	stored, err := r.GetByID(ctx, receipt.ID)
	if err != nil {
		return nil, err
	}
	*u = *stored
	return stored, nil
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

// ListByIDs 批量返回指定用户的展示字段；租户限定复用统一 scoped seam。
func (r *GormUserRepository) ListByIDs(ctx context.Context, ids []string) ([]domain.User, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var users []domain.User
	if len(ids) == 0 {
		return users, nil
	}
	err = s.Select("id, display_name").Where("id IN ?", ids).Find(&users).Error
	return users, err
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
		Where("user_orgs.org_id = ? AND user_orgs.ended_at IS NULL", orgID).
		Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

// userUpdateColumns 是成功 CAS 后写入的全部可变列。验证时间也属于账号资料：
// 遗漏它们会让「管理员确认邮箱」看起来成功、回读却是 null，也会让改绑后的
// 新邮箱/手机号继续继承旧的已验证状态。
func userUpdateColumns(u *domain.User, credentialVersion int64) map[string]any {
	return map[string]any{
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
		"mfa_required":       u.MFARequired,
		"email_verified_at":  u.EmailVerifiedAt,
		"phone_verified_at":  u.PhoneVerifiedAt,
		"credential_version": credentialVersion,
		"failed_count":       u.FailedCount,
		"locked_until":       u.LockedUntil,
		// last_login_at 只由认证链路写入；admin 资料编辑不得把它覆盖成旧值。
		"updated_at": u.UpdatedAt,
		"version":    gorm.Expr("version + 1"),
	}
}

// Update 只写本仓储拥有的可变列，并对 id/tenant_id/软删做显式限定。
//
// 字段级 Updates(map) 取代整体 Save，消除两类丢更新——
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
	before := *u
	err := uow.New(r.store).Record(ctx, userAction(ctx, "user.update"), []string{u.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		var credentialVersion int64
		err = s.Transaction(func(tx *gorm.DB) error {
			var old domain.User
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&old, "id = ?", u.ID).Error; err != nil {
				if isNotFound(err) {
					return ErrNotFound
				}
				return err
			}
			if old.Version != u.Version {
				return versionConflictError()
			}
			credentialVersion, _ = credentialgeneration.Next(old, *u)
			res := tx.Model(&domain.User{}).
				Where("id = ? AND deleted_at IS NULL AND version = ?", u.ID, u.Version).
				Updates(userUpdateColumns(u, credentialVersion))
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				// 区分「行不存在」与「版本陈旧」——后者必须返回 409 让调用方重读重试。
				// 注意 version + 1 永远改变行，所以 MySQL 的「值未变化返回 0」在这里不成立。
				var count int64
				if err := tx.Model(&domain.User{}).Where("id = ? AND deleted_at IS NULL", u.ID).Count(&count).Error; err != nil {
					return err
				}
				if count == 0 {
					return ErrNotFound
				}
				return versionConflictError()
			}
			return nil
		})
		if err != nil {
			return err
		}
		u.Version++
		u.CredentialVersion = credentialVersion
		return nil

	})
	if err != nil {
		*u = before
	}
	return err
}

func (r *GormUserRepository) Delete(ctx context.Context, id string) error {
	return r.deleteWhere(ctx, id, 0)
}

// DeleteVersion 把条件删除（If-Match）的版本判定放进同一条 UPDATE：
// 读到与写入之间被其他写入推进版本时，更新不命中，返回 ErrVersionConflict。
func (r *GormUserRepository) DeleteVersion(ctx context.Context, id string, expectedVersion int64) error {
	if expectedVersion <= 0 {
		return r.Delete(ctx, id)
	}
	return r.deleteWhere(ctx, id, expectedVersion)
}

func (r *GormUserRepository) deleteWhere(ctx context.Context, id string, expectedVersion int64) error {
	return uow.New(r.store).Record(ctx, userAction(ctx, "user.delete"), []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		q := s.Model(&domain.User{}).Where("id = ? AND deleted_at IS NULL", id)
		if expectedVersion > 0 {
			q = q.Where("version = ?", expectedVersion)
		}
		res := q.Updates(map[string]any{"deleted_at": time.Now().UTC(), "credential_version": gorm.Expr("credential_version + 1"), "version": gorm.Expr("version + 1")})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			// 区分「已不存在」与「版本过期」：前者是 404，后者是可重读的冲突。
			var current domain.User
			if err := s.Where("id = ? AND deleted_at IS NULL", id).First(&current).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return ErrNotFound
				}
				return err
			}
			return ErrVersionConflict
		}
		return nil

	})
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
	return membership.New(r.store).Replace(ctx, userID, bindings)
}

func (r *GormUserRepository) GetOrgs(ctx context.Context, userID string) ([]domain.UserOrg, error) {
	return membership.New(r.store).List(ctx, userID, false)
}

func (r *GormUserRepository) SetMembershipStatus(ctx context.Context, userID, id, status string) error {
	return membership.New(r.store).Transition(ctx, userID, id, status)
}
func (r *GormUserRepository) MembershipHistory(ctx context.Context, userID string) ([]domain.UserOrg, error) {
	return membership.New(r.store).List(ctx, userID, true)
}

var _ UserRepository = (*GormUserRepository)(nil)
