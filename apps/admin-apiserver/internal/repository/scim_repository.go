package repository

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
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
// 写路径只暴露 UoW 保护的事务性意图方法，杜绝绕过策略版本与 outbox 的裸写原语。
type SCIMGroupRepository interface {
	GetByID(ctx context.Context, id string) (*domain.SCIMGroup, error)
	// ListByIDs 批量读取组展示信息（按 id 列表，返回纯 Go 切片，不泄漏 ORM 句柄）。
	ListByIDs(ctx context.Context, ids []string) ([]domain.SCIMGroup, error)
	GetByExternalID(ctx context.Context, externalID string) (*domain.SCIMGroup, error)
	List(ctx context.Context, offset, limit int) ([]domain.SCIMGroup, error)
	// DeleteVersion 把 If-Match 的版本判定放进删除事务：expectedVersion 为 0
	// 表示请求无条件，保持无条件删除；版本已变时返回 ErrVersionConflict。
	DeleteVersion(ctx context.Context, id string, expectedVersion int64) error
	ListMembers(ctx context.Context, groupID string) ([]domain.SCIMGroupMember, error)
	// ListMembersForGroups 批量读取多个组的直接成员，返回按 group_id 排序的扁平行。
	ListMembersForGroups(ctx context.Context, groupIDs []string) ([]domain.SCIMGroupMember, error)
	// ListGroupEdges 用单条查询读取租户内全部 Group→Group 成员边，供嵌套组环检测使用。
	ListGroupEdges(ctx context.Context) ([]domain.SCIMGroupMember, error)
	// ListGroupsForMember 反查单个用户直接所属的 SCIM Group（用于 User.groups，只读）。
	ListGroupsForMember(ctx context.Context, memberID string) ([]domain.SCIMGroup, error)
	// ListGroupsForMembers 批量反查多个用户直接所属的 SCIM Group，消除列表 N+1。
	ListGroupsForMembers(ctx context.Context, memberIDs []string) (map[string][]domain.SCIMGroup, error)
	// CreateWithMembers / UpdateWithMembers / ApplyMemberChanges 是唯一的组写入口：
	// externalId 唯一性、环检测、数据变更、策略版本递增与 outbox 在同一次 uow 事务提交。
	CreateWithMembers(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) error
	UpdateWithMembers(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) error
	ApplyMemberChanges(ctx context.Context, groupID string, changes []domain.MemberChange, group *domain.SCIMGroup) error
}

// SCIMUserExtRepository 保存 SCIM 用户专属元数据，身份字段仍以 users 表为准。
type SCIMUserExtRepository interface {
	GetByUserID(ctx context.Context, userID string) (*domain.SCIMUserExt, error)
	ListByUserIDs(ctx context.Context, userIDs []string) (map[string]domain.SCIMUserExt, error)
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

func (r *GormSCIMGroupRepository) create(ctx context.Context, group *domain.SCIMGroup) error {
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

// ListByIDs 批量读取组展示字段，返回纯 Go 切片。
func (r *GormSCIMGroupRepository) ListByIDs(ctx context.Context, ids []string) ([]domain.SCIMGroup, error) {
	if len(ids) == 0 {
		return []domain.SCIMGroup{}, nil
	}
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var groups []domain.SCIMGroup
	err = scoped.Model(&domain.SCIMGroup{}).
		Select("id, tenant_id, display_name").
		Where("deleted_at IS NULL AND id IN ?", ids).
		Find(&groups).Error
	return groups, err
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

// update 以调用方读到的 version 做 CAS，并用 gorm.Expr 原子递增，
// 两步都在同一条 UPDATE 内完成——不再「读出来 +1 再绝对写」，并发写不会互相覆盖版本。
// 版本不匹配返回 409（ErrVersionConflict），与 If-Match 语义一致。
func (r *GormSCIMGroupRepository) update(ctx context.Context, group *domain.SCIMGroup) error {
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

// DeleteVersion 只在版本仍等于 expectedVersion 时删除（expectedVersion <= 0 表示无条件删除）。
func (r *GormSCIMGroupRepository) DeleteVersion(ctx context.Context, id string, expectedVersion int64) error {
	if expectedVersion < 0 {
		expectedVersion = 0
	}
	return r.deleteVersion(ctx, id, expectedVersion)
}

func (r *GormSCIMGroupRepository) deleteVersion(ctx context.Context, id string, expectedVersion int64) error {
	return uow.New(r.store).Change(ctx, "scim.groups.delete", []string{id}, func(ctx context.Context) error {
		scoped, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		update := scoped.Model(&domain.SCIMGroup{}).Where("id = ?", id)
		if expectedVersion > 0 {
			update = update.Where("version = ?", expectedVersion)
		}
		res := update.Updates(map[string]any{
			"deleted_at": now, "updated_at": now, "version": gorm.Expr("version + 1"),
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			if _, err := r.GetByID(ctx, id); errors.Is(err, ErrNotFound) {
				return ErrNotFound
			}
			return versionConflictError()
		}
		// 删除组时清理该组自身持有的成员与在其他组中的成员引用，避免悬空引用。
		// 组来源绑定必须一并软撤销，否则组重建后旧授权会意外复活。
		// 全部数据变更、版本递增与 outbox 由 uow 在同一事务内提交。
		if err := scoped.Model(&domain.GroupRoleBinding{}).
			Where("group_id = ? AND revoked_at IS NULL", id).
			Update("revoked_at", now).Error; err != nil {
			return err
		}
		return scoped.Where("group_id = ? OR member_id = ?", id, id).Delete(&domain.SCIMGroupMember{}).Error
	})
}

func (r *GormSCIMGroupRepository) ListMembers(ctx context.Context, groupID string) ([]domain.SCIMGroupMember, error) {
	members, err := r.ListMembersForGroups(ctx, []string{groupID})
	if err != nil || len(members) == 0 || members[0].GroupID != groupID {
		return members, err
	}
	end := 1
	for end < len(members) && members[end].GroupID == groupID {
		end++
	}
	return members[:end], nil
}

// ListMembersForGroups 批量读取多个组的直接成员，返回按 group_id/member_type/member_id
// 排序的扁平行；调用方按 GroupID 分段消费。
func (r *GormSCIMGroupRepository) ListMembersForGroups(ctx context.Context, groupIDs []string) ([]domain.SCIMGroupMember, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var members []domain.SCIMGroupMember
	if len(groupIDs) == 0 {
		return members, nil
	}
	err = scoped.Model(&domain.SCIMGroupMember{}).Select("tenant_id, group_id, member_id, member_type").Where("group_id IN ?", groupIDs).Order("group_id, member_type, member_id").Find(&members).Error
	return members, err
}

// ListGroupEdges 只取 member_type = 'Group' 的成员行：嵌套组环检测需要全部
// 组间边，逐组查询会退化为 N+1 扫描（ADMIN-25）。
func (r *GormSCIMGroupRepository) ListGroupEdges(ctx context.Context) ([]domain.SCIMGroupMember, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var members []domain.SCIMGroupMember
	err = scoped.Model(&domain.SCIMGroupMember{}).
		Select("tenant_id, group_id, member_id, member_type").
		Where("member_type = ?", "Group").
		Find(&members).Error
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

// ListGroupsForMembers 批量反查多个用户直接所属的 SCIM Group，消除列表 N+1。
func (r *GormSCIMGroupRepository) ListGroupsForMembers(ctx context.Context, memberIDs []string) (map[string][]domain.SCIMGroup, error) {
	out := make(map[string][]domain.SCIMGroup, len(memberIDs))
	if len(memberIDs) == 0 {
		return out, nil
	}
	spec, err := db.TenantOf(ctx, "scim_groups")
	if err != nil || spec.TenantID() == "" {
		return out, err
	}
	scoped, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	type memberGroupRow struct {
		MemberID string
		domain.SCIMGroup
	}
	var rows []memberGroupRow
	err = scoped.Model(&domain.SCIMGroup{}).
		Select("m.member_id AS member_id, scim_groups.*").
		Joins("JOIN scim_group_members m ON m.group_id = scim_groups.id AND m.tenant_id = scim_groups.tenant_id").
		Where("m.member_id IN ? AND m.member_type = ?", memberIDs, "User").
		Order("m.member_id, scim_groups.id").
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.MemberID] = append(out[row.MemberID], row.SCIMGroup)
	}
	return out, nil
}

func (r *GormSCIMGroupRepository) replaceMembers(ctx context.Context, groupID string, members []domain.SCIMGroupMember) error {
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

func (r *GormSCIMGroupRepository) addMembers(ctx context.Context, groupID string, members []domain.SCIMGroupMember) error {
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

func (r *GormSCIMGroupRepository) removeMembers(ctx context.Context, groupID, memberID string) error {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return err
	}
	return scoped.Where("group_id = ? AND member_id = ?", groupID, memberID).Delete(&domain.SCIMGroupMember{}).Error
}

func (r *GormSCIMGroupRepository) ensureExternalIDUnique(ctx context.Context, group *domain.SCIMGroup) error {
	if group.ExternalID == nil || *group.ExternalID == "" {
		return nil
	}
	other, err := r.GetByExternalID(ctx, *group.ExternalID)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if other.ID != group.ID {
		return response.NewAPIError(response.CodeConflict, "externalId already exists", nil)
	}
	return nil
}

// CreateWithMembers / UpdateWithMembers / ApplyMemberChanges 是 SCIM Group 的唯一写入口。
// 每个方法只打开一次 uow：externalId 唯一性、环检测、数据、policy_version 与 outbox 同事务提交；
// 版本 CAS 失败时整批回滚，不留下部分成员变更或策略版本跳号。
func (r *GormSCIMGroupRepository) CreateWithMembers(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	if _, err := tenantForDeclared(ctx, group.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "scim.groups.create", []string{group.ID}, func(ctx context.Context) error {
		if err := r.ensureExternalIDUnique(ctx, group); err != nil {
			return err
		}
		if err := validateNoCycle(ctx, r, group.ID, members); err != nil {
			return err
		}
		if err := r.create(ctx, group); err != nil {
			return err
		}
		return r.replaceMembers(ctx, group.ID, members)
	})
}

func (r *GormSCIMGroupRepository) UpdateWithMembers(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	if _, err := tenantForDeclared(ctx, group.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "scim.groups.update", []string{group.ID}, func(ctx context.Context) error {
		if err := r.ensureExternalIDUnique(ctx, group); err != nil {
			return err
		}
		if err := validateNoCycle(ctx, r, group.ID, members); err != nil {
			return err
		}
		if err := r.update(ctx, group); err != nil {
			return err
		}
		return r.replaceMembers(ctx, group.ID, members)
	})
}

func (r *GormSCIMGroupRepository) ApplyMemberChanges(ctx context.Context, groupID string, changes []domain.MemberChange, group *domain.SCIMGroup) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	if _, err := tenantForDeclared(ctx, group.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "scim.groups.patch", []string{groupID}, func(ctx context.Context) error {
		if err := r.ensureExternalIDUnique(ctx, group); err != nil {
			return err
		}
		touchesGroup := false
		for _, change := range changes {
			switch change.Kind {
			case domain.MemberChangeRemove:
				if err := r.removeMembers(ctx, groupID, change.TargetID); err != nil {
					return err
				}
			case domain.MemberChangeAdd:
				if err := r.addMembers(ctx, groupID, change.Members); err != nil {
					return err
				}
				if hasGroupMember(change.Members) {
					touchesGroup = true
				}
			case domain.MemberChangeReplace:
				if err := r.replaceMembers(ctx, groupID, change.Members); err != nil {
					return err
				}
				if hasGroupMember(change.Members) {
					touchesGroup = true
				}
			}
		}
		// 先落删除/替换（以及同批新增），再校验环：检测看到的是本次 PATCH 后的
		// 最终成员集合，不会因已移除的旧边被误判，且只需一条 Group 边查询。
		if touchesGroup {
			if err := validateGraphNoCycle(ctx, r, groupID, nil); err != nil {
				return err
			}
		}
		// 成员变更同样递增 SCIM version，ETag 必须反映真实状态。
		return r.update(ctx, group)
	})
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

func (r *GormSCIMUserExtRepository) ListByUserIDs(ctx context.Context, userIDs []string) (map[string]domain.SCIMUserExt, error) {
	out := make(map[string]domain.SCIMUserExt, len(userIDs))
	if len(userIDs) == 0 {
		return out, nil
	}
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var rows []domain.SCIMUserExt
	if err := scoped.Where("user_id IN ? AND deleted_at IS NULL", userIDs).Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.UserID] = row
	}
	return out, nil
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

// Save  upsert 扩展属性。版本由 users.version 统一持有，这里不再做 CAS：
// SCIM 的 If-Match 在 handler 里对 users.version 校验，写路径经 UserService
// 原子递增同一版本，因此 ext 表退化为纯属性存储（external_id）。
// 软删行直接恢复，避免 ext 行被删后重建撞主键。
func (r *GormSCIMUserExtRepository) Save(ctx context.Context, ext *domain.SCIMUserExt) error {
	if _, err := tenantForDeclared(ctx, ext.TenantID); err != nil {
		return err
	}
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	var existing domain.SCIMUserExt
	err = scoped.Unscoped().Where("user_id = ?", ext.UserID).First(&existing).Error
	if err == nil {
		ext.CreatedAt, ext.UpdatedAt = existing.CreatedAt, now
		return scoped.Unscoped().Model(&domain.SCIMUserExt{}).Where("user_id = ?", ext.UserID).
			Updates(map[string]any{"external_id": ext.ExternalID, "deleted_at": nil, "updated_at": now}).Error
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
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
		"deleted_at": now, "updated_at": now,
	}).Error
}

var _ SCIMGroupRepository = (*GormSCIMGroupRepository)(nil)
var _ SCIMUserExtRepository = (*GormSCIMUserExtRepository)(nil)
