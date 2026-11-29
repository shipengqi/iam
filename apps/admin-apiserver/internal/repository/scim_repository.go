package repository

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// ErrVersionConflict 表示 version CAS 未命中：调用方按读到的版本写入前，
// 另一写入者已提交。ETag/If-Match 依赖该语义，不能静默成功。
var ErrVersionConflict = errors.New("repository: version conflict")

// versionConflictError 返回 409；handler 的通用 apiError 按 errors.As(*response.APIError)
// 映射为 SCIM 冲突，无需改动 scim 错误映射（本轮不在改动范围）。
func versionConflictError() error {
	err := response.NewAPIError(response.CodeConflict, "resource version conflict", nil)
	err.Cause = ErrVersionConflict
	return err
}

// SCIMGroupRepository 保存标准 SCIM Group 资源与成员关系，全部操作在租户上下文内。
type SCIMGroupRepository interface {
	Create(ctx context.Context, group *domain.SCIMGroup) error
	GetByID(ctx context.Context, id string) (*domain.SCIMGroup, error)
	GetByExternalID(ctx context.Context, externalID string) (*domain.SCIMGroup, error)
	List(ctx context.Context, offset, limit int) ([]domain.SCIMGroup, error)
	Count(ctx context.Context) (int, error)
	// Update 更新资源并递增 version，调用方应先用 GetByID 做 If-Match 校验。
	Update(ctx context.Context, group *domain.SCIMGroup) error
	Delete(ctx context.Context, id string) error
	ListMembers(ctx context.Context, groupID string) ([]domain.SCIMGroupMember, error)
	// ListGroupsForMember 反查用户直接所属的 SCIM Group（用于 User.groups，只读）。
	ListGroupsForMember(ctx context.Context, memberID string) ([]domain.SCIMGroup, error)
	ReplaceMembers(ctx context.Context, groupID string, members []domain.SCIMGroupMember) error
	AddMembers(ctx context.Context, groupID string, members []domain.SCIMGroupMember) error
	RemoveMembers(ctx context.Context, memberID string) error
}

// SCIMUserExtRepository 保存 SCIM 用户专属元数据，身份字段仍以 users 表为准。
type SCIMUserExtRepository interface {
	GetByUserID(ctx context.Context, userID string) (*domain.SCIMUserExt, error)
	GetByExternalID(ctx context.Context, externalID string) (*domain.SCIMUserExt, error)
	Save(ctx context.Context, ext *domain.SCIMUserExt) error
	Delete(ctx context.Context, userID string) error
}

type GormSCIMGroupRepository struct{ store *db.Store }

func NewGormSCIMGroupRepository(store *db.Store) *GormSCIMGroupRepository {
	return &GormSCIMGroupRepository{store: store}
}

func (r *GormSCIMGroupRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

func (r *GormSCIMGroupRepository) Create(ctx context.Context, group *domain.SCIMGroup) error {
	if _, err := tenantForDeclared(ctx, group.TenantID); err != nil {
		return err
	}
	scoped, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	if group.Version == 0 {
		group.Version = 1
	}
	now := time.Now().UTC()
	group.CreatedAt, group.UpdatedAt = now, now
	return scoped.Create(group).Error
}

func (r *GormSCIMGroupRepository) GetByID(ctx context.Context, id string) (*domain.SCIMGroup, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var group domain.SCIMGroup
	err = scoped.Where("id = ? AND deleted_at IS NULL", id).First(&group).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &group, err
}

func (r *GormSCIMGroupRepository) GetByExternalID(ctx context.Context, externalID string) (*domain.SCIMGroup, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var group domain.SCIMGroup
	err = scoped.Where("external_id = ? AND deleted_at IS NULL", externalID).First(&group).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &group, err
}

func (r *GormSCIMGroupRepository) List(ctx context.Context, offset, limit int) ([]domain.SCIMGroup, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var groups []domain.SCIMGroup
	err = scoped.Where("deleted_at IS NULL").Order("created_at DESC").Offset(offset).Limit(limit).Find(&groups).Error
	return groups, err
}

func (r *GormSCIMGroupRepository) Count(ctx context.Context) (int, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return 0, err
	}
	var total int64
	err = scoped.Model(&domain.SCIMGroup{}).Where("deleted_at IS NULL").Count(&total).Error
	return int(total), err
}

// Update 以调用方读到的 version 做 CAS，并用 gorm.Expr 原子递增，
// 两步都在同一条 UPDATE 内完成——不再「读出来 +1 再绝对写」，并发写不会互相覆盖版本。
// 版本不匹配返回 409（ErrVersionConflict），与 If-Match 语义一致。
func (r *GormSCIMGroupRepository) Update(ctx context.Context, group *domain.SCIMGroup) error {
	if _, err := tenantForDeclared(ctx, group.TenantID); err != nil {
		return err
	}
	scoped, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	res := scoped.Model(&domain.SCIMGroup{}).
		Where("id = ? AND version = ? AND deleted_at IS NULL", group.ID, group.Version).
		Updates(map[string]any{
			"display_name": group.DisplayName,
			"external_id":  group.ExternalID,
			"version":      gorm.Expr("version + 1"),
			"updated_at":   now,
		})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		// 区分「资源已不存在」与「版本冲突」，两者都不能静默成功。
		if _, err := r.GetByID(ctx, group.ID); errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return versionConflictError()
	}
	group.UpdatedAt = now
	// 回读拿到原子递增后的版本，ETag 必须反映真实存储值。
	return scoped.Where("id = ? AND deleted_at IS NULL", group.ID).First(group).Error
}

func (r *GormSCIMGroupRepository) Delete(ctx context.Context, id string) error {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	err = scoped.Model(&domain.SCIMGroup{}).Where("id = ?", id).Updates(map[string]any{
		"deleted_at": now, "updated_at": now, "version": gorm.Expr("version + 1"),
	}).Error
	if err != nil {
		return err
	}
	// 删除组时清理成员关系，避免悬空引用（嵌套组子成员仍保留其自身关系）。
	// scoped 句柄由 Store 保证可安全复用，上面的 Model 不会污染此处的条件。
	// 同时清理该组自身持有的成员与在其他组中的成员引用，避免悬空引用。
	return scoped.Where("group_id = ? OR member_id = ?", id, id).Delete(&domain.SCIMGroupMember{}).Error
}

func (r *GormSCIMGroupRepository) ListMembers(ctx context.Context, groupID string) ([]domain.SCIMGroupMember, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var members []domain.SCIMGroupMember
	err = scoped.Where("group_id = ?", groupID).Order("member_type, member_id").Find(&members).Error
	return members, err
}

// ListGroupsForMember 的 JOIN 租户限定由 TenantOf 生成，调用方不再手写表名条件。
func (r *GormSCIMGroupRepository) ListGroupsForMember(ctx context.Context, memberID string) ([]domain.SCIMGroup, error) {
	spec, err := db.TenantOf(ctx, "scim_groups")
	if err != nil || spec.TenantID() == "" || memberID == "" {
		return []domain.SCIMGroup{}, err
	}
	scoped, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	var groups []domain.SCIMGroup
	err = scoped.Model(&domain.SCIMGroup{}).
		Joins("JOIN scim_group_members m ON m.group_id = scim_groups.id AND m.tenant_id = scim_groups.tenant_id").
		Where("m.member_id = ? AND m.member_type = ?", memberID, "User").
		Order("scim_groups.id").Find(&groups).Error
	return groups, err
}

func (r *GormSCIMGroupRepository) ReplaceMembers(ctx context.Context, groupID string, members []domain.SCIMGroupMember) error {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return scoped.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("group_id = ?", groupID).Delete(&domain.SCIMGroupMember{}).Error; err != nil {
			return err
		}
		if len(members) == 0 {
			return nil
		}
		rows := make([]domain.SCIMGroupMember, 0, len(members))
		seen := map[string]bool{}
		for _, m := range members {
			key := m.MemberType + ":" + m.MemberID
			if seen[key] {
				continue
			}
			seen[key] = true
			m.GroupID = groupID
			m.CreatedAt = time.Now().UTC()
			rows = append(rows, m)
		}
		return tx.Create(&rows).Error
	})
}

func (r *GormSCIMGroupRepository) AddMembers(ctx context.Context, groupID string, members []domain.SCIMGroupMember) error {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	if len(members) == 0 {
		return nil
	}
	rows := make([]domain.SCIMGroupMember, 0, len(members))
	for _, m := range members {
		m.GroupID = groupID
		m.CreatedAt = time.Now().UTC()
		rows = append(rows, m)
	}
	// 重复成员冲突时忽略，保证 add 幂等（PG: ON CONFLICT DO NOTHING，MySQL: INSERT IGNORE）。
	return scoped.Clauses(clause.OnConflict{DoNothing: true}).Create(&rows).Error
}

func (r *GormSCIMGroupRepository) RemoveMembers(ctx context.Context, memberID string) error {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return scoped.Where("member_id = ?", memberID).Delete(&domain.SCIMGroupMember{}).Error
}

type GormSCIMUserExtRepository struct{ store *db.Store }

func NewGormSCIMUserExtRepository(store *db.Store) *GormSCIMUserExtRepository {
	return &GormSCIMUserExtRepository{store: store}
}

func (r *GormSCIMUserExtRepository) GetByUserID(ctx context.Context, userID string) (*domain.SCIMUserExt, error) {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var ext domain.SCIMUserExt
	err = scoped.Where("user_id = ? AND deleted_at IS NULL", userID).First(&ext).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &ext, err
}

func (r *GormSCIMUserExtRepository) GetByExternalID(ctx context.Context, externalID string) (*domain.SCIMUserExt, error) {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var ext domain.SCIMUserExt
	err = scoped.Where("external_id = ? AND deleted_at IS NULL", externalID).First(&ext).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &ext, err
}

// Save 以调用方读到的 version 做 CAS，版本用 gorm.Expr 原子递增：
// PATCH/PUT 的 If-Match 之后若有人抢先写入，本次返回 409 而不是覆盖对方。
//
// 两类「CAS 未命中」必须区分：
//   - 行不存在：SCIM 对历史用户的 ext 行是懒建的（loadUserExt 返回 Version=1 的占位），
//     这里补建，保持原先 PUT 自动建 ext 的行为；
//   - 行存在：说明版本已过期（并发写），返回 409。
func (r *GormSCIMUserExtRepository) Save(ctx context.Context, ext *domain.SCIMUserExt) error {
	if _, err := tenantForDeclared(ctx, ext.TenantID); err != nil {
		return err
	}
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if ext.Version > 0 {
		res := scoped.Model(&domain.SCIMUserExt{}).
			Where("user_id = ? AND version = ? AND deleted_at IS NULL", ext.UserID, ext.Version).
			Updates(map[string]any{
				"external_id": ext.ExternalID,
				"version":     gorm.Expr("version + 1"),
				"updated_at":  now,
			})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected > 0 {
			ext.Version++
			ext.UpdatedAt = now
			return nil
		}
		if _, err := r.GetByUserID(ctx, ext.UserID); !errors.Is(err, ErrNotFound) {
			if err != nil {
				return err
			}
			return versionConflictError()
		}
	}
	ext.Version = 1
	ext.CreatedAt, ext.UpdatedAt = now, now
	return scoped.Create(ext).Error
}

func (r *GormSCIMUserExtRepository) Delete(ctx context.Context, userID string) error {
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return scoped.Model(&domain.SCIMUserExt{}).Where("user_id = ?", userID).Updates(map[string]any{
		"deleted_at": now, "updated_at": now, "version": gorm.Expr("version + 1"),
	}).Error
}

var _ SCIMGroupRepository = (*GormSCIMGroupRepository)(nil)
var _ SCIMUserExtRepository = (*GormSCIMUserExtRepository)(nil)
