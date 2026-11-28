package repository

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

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
	return r.store.Scoped(ctx)
}

func (r *GormSCIMGroupRepository) Create(ctx context.Context, group *domain.SCIMGroup) error {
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

func (r *GormSCIMGroupRepository) Update(ctx context.Context, group *domain.SCIMGroup) error {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	group.Version++
	group.UpdatedAt = time.Now().UTC()
	err = scoped.Model(&domain.SCIMGroup{}).Where("id = ?", group.ID).Updates(map[string]any{
		"display_name": group.DisplayName,
		"external_id":  group.ExternalID,
		"version":      group.Version,
		"updated_at":   group.UpdatedAt,
	}).Error
	if err == nil {
		err = scoped.Where("id = ?", group.ID).First(group).Error
	}
	return err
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
	// 必须重新获取 scoped 句柄：上面的 Model(&SCIMGroup{}) 会污染链式 Statement。
	// 同时清理该组自身持有的成员与在其他组中的成员引用，避免悬空引用。
	cleanup, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return cleanup.Where("group_id = ? OR member_id = ?", id, id).Delete(&domain.SCIMGroupMember{}).Error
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

// ListGroupsForMember 使用显式表名与 tenant_id 条件，避免 Scoped 的未限定条件在 JOIN 中产生歧义。
func (r *GormSCIMGroupRepository) ListGroupsForMember(ctx context.Context, memberID string) ([]domain.SCIMGroup, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil || tenantID == "" || memberID == "" {
		return []domain.SCIMGroup{}, err
	}
	var groups []domain.SCIMGroup
	err = r.store.Raw(ctx).Model(&domain.SCIMGroup{}).
		Joins("JOIN scim_group_members m ON m.group_id = scim_groups.id AND m.tenant_id = scim_groups.tenant_id").
		Where("scim_groups.tenant_id = ? AND m.member_id = ? AND m.member_type = ?", tenantID, memberID, "User").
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
	scoped, err := r.store.Scoped(ctx)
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
	scoped, err := r.store.Scoped(ctx)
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

func (r *GormSCIMUserExtRepository) Save(ctx context.Context, ext *domain.SCIMUserExt) error {
	scoped, err := r.store.Scoped(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	existing, err := r.GetByUserID(ctx, ext.UserID)
	if err == nil {
		ext.Version = existing.Version + 1
		ext.CreatedAt = existing.CreatedAt
		ext.UpdatedAt = now
		return scoped.Model(&domain.SCIMUserExt{}).Where("user_id = ?", ext.UserID).Updates(map[string]any{
			"external_id": ext.ExternalID, "version": ext.Version, "updated_at": now,
		}).Error
	}
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	ext.Version = 1
	ext.CreatedAt, ext.UpdatedAt = now, now
	return scoped.Create(ext).Error
}

func (r *GormSCIMUserExtRepository) Delete(ctx context.Context, userID string) error {
	scoped, err := r.store.Scoped(ctx)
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
