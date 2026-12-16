package repository

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// MemorySCIMGroupRepository 是 SCIMGroupRepository 的进程内实现，仅供单元测试。
type MemorySCIMGroupRepository struct {
	mu      sync.RWMutex
	groups  map[string]*domain.SCIMGroup
	members map[string][]domain.SCIMGroupMember
	order   []string
}

func NewMemorySCIMGroupRepository() *MemorySCIMGroupRepository {
	return &MemorySCIMGroupRepository{
		groups: map[string]*domain.SCIMGroup{}, members: map[string][]domain.SCIMGroupMember{},
	}
}

func (r *MemorySCIMGroupRepository) Create(ctx context.Context, group *domain.SCIMGroup) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.groups[group.ID]; ok {
		return ErrDuplicateCode
	}
	if group.ExternalID != nil && *group.ExternalID != "" {
		for _, existing := range r.groups {
			if existing.ExternalID != nil && *existing.ExternalID == *group.ExternalID {
				return ErrDuplicateCode
			}
		}
	}
	clone := *group
	if clone.Version == 0 {
		clone.Version = 1
	}
	if clone.CreatedAt.IsZero() {
		clone.CreatedAt = time.Now().UTC()
	}
	clone.UpdatedAt = clone.CreatedAt
	*group = clone
	r.groups[group.ID] = &clone
	r.order = append(r.order, group.ID)
	return nil
}

func (r *MemorySCIMGroupRepository) GetByID(ctx context.Context, id string) (*domain.SCIMGroup, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	group, ok := r.groups[id]
	if !ok || group.DeletedAt.Valid {
		return nil, ErrNotFound
	}
	clone := *group
	return &clone, nil
}

func (r *MemorySCIMGroupRepository) GetByExternalID(ctx context.Context, externalID string) (*domain.SCIMGroup, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, group := range r.groups {
		if !group.DeletedAt.Valid && group.ExternalID != nil && *group.ExternalID == externalID {
			clone := *group
			return &clone, nil
		}
	}
	return nil, ErrNotFound
}

func (r *MemorySCIMGroupRepository) List(ctx context.Context, offset, limit int) ([]domain.SCIMGroup, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.order))
	for i := len(r.order) - 1; i >= 0; i-- {
		if g := r.groups[r.order[i]]; g != nil && !g.DeletedAt.Valid {
			ids = append(ids, r.order[i])
		}
	}
	end := offset + limit
	if offset > len(ids) {
		offset = len(ids)
	}
	if end > len(ids) || limit <= 0 {
		end = len(ids)
	}
	out := make([]domain.SCIMGroup, 0, end-offset)
	for _, id := range ids[offset:end] {
		out = append(out, *r.groups[id])
	}
	return out, nil
}

func (r *MemorySCIMGroupRepository) Count(ctx context.Context) (int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	total := 0
	for _, group := range r.groups {
		if !group.DeletedAt.Valid {
			total++
		}
	}
	return total, nil
}

// Update 与 GORM 实现保持同一 CAS 语义：调用方带 version 时必须与存储值一致，
// 否则返回版本冲突，避免两个按旧版本读出的写入互相覆盖。
func (r *MemorySCIMGroupRepository) Update(ctx context.Context, group *domain.SCIMGroup) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.groups[group.ID]
	if !ok || existing.DeletedAt.Valid {
		return ErrNotFound
	}
	if group.Version != existing.Version {
		return versionConflictError()
	}
	clone := *group
	clone.Version = existing.Version + 1
	clone.CreatedAt = existing.CreatedAt
	clone.UpdatedAt = time.Now().UTC()
	*group = clone
	r.groups[group.ID] = &clone
	return nil
}

func (r *MemorySCIMGroupRepository) Delete(ctx context.Context, id string) error {
	return r.DeleteVersion(ctx, id, 0)
}

// DeleteVersion 与 GORM 实现同语义：版本仍是读到的那个才删除。
func (r *MemorySCIMGroupRepository) DeleteVersion(ctx context.Context, id string, expectedVersion int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	group, ok := r.groups[id]
	if !ok || group.DeletedAt.Valid {
		return ErrNotFound
	}
	if expectedVersion > 0 && group.Version != expectedVersion {
		return versionConflictError()
	}
	now := time.Now().UTC()
	clone := *group
	clone.DeletedAt = gorm.DeletedAt{Time: now, Valid: true}
	clone.UpdatedAt = now
	clone.Version++
	r.groups[id] = &clone
	delete(r.members, id)
	for groupID, members := range r.members {
		kept := members[:0]
		for _, m := range members {
			if m.MemberID != id {
				kept = append(kept, m)
			}
		}
		r.members[groupID] = kept
	}
	return nil
}

// ListByIDs 批量读取展示字段，返回可在测试中消费的 gorm 句柄。
func (r *MemorySCIMGroupRepository) ListByIDs(_ context.Context, ids []string) *gorm.DB {
	if len(ids) == 0 {
		return nil
	}
	selected := make(map[string]bool, len(ids))
	for _, id := range ids {
		selected[id] = true
	}
	r.mu.RLock()
	rows := make([]domain.SCIMGroup, 0, len(ids))
	for id, group := range r.groups {
		if selected[id] && !group.DeletedAt.Valid {
			rows = append(rows, *group)
		}
	}
	r.mu.RUnlock()
	return dryGroupQuery().Where("deleted_at IS NULL AND id IN ?", ids).Find(&rows)
}

func dryGroupQuery() *gorm.DB {
	gdb, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}), &gorm.Config{
		DryRun: true, DisableAutomaticPing: true, Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		panic("memory scim: dry query: " + err.Error())
	}
	return gdb.Model(&domain.SCIMGroup{})
}

func (r *MemorySCIMGroupRepository) ListMembers(ctx context.Context, groupID string) ([]domain.SCIMGroupMember, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.SCIMGroupMember, len(r.members[groupID]))
	copy(out, r.members[groupID])
	sort.Slice(out, func(i, j int) bool {
		if out[i].MemberType != out[j].MemberType {
			return out[i].MemberType < out[j].MemberType
		}
		return out[i].MemberID < out[j].MemberID
	})
	return out, nil
}

// ListMembersForGroups 批量读取多个组的直接成员，按 group_id/member_type/member_id 排序。
func (r *MemorySCIMGroupRepository) ListMembersForGroups(_ context.Context, groupIDs []string) ([]domain.SCIMGroupMember, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	selected := make(map[string]bool, len(groupIDs))
	for _, id := range groupIDs {
		selected[id] = true
	}
	out := make([]domain.SCIMGroupMember, 0)
	for groupID, members := range r.members {
		if !selected[groupID] {
			continue
		}
		out = append(out, members...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].GroupID != out[j].GroupID {
			return out[i].GroupID < out[j].GroupID
		}
		if out[i].MemberType != out[j].MemberType {
			return out[i].MemberType < out[j].MemberType
		}
		return out[i].MemberID < out[j].MemberID
	})
	return out, nil
}

// ListGroupEdges 返回进程内全部 Group→Group 边，与 GORM 实现保持同一查询语义。
func (r *MemorySCIMGroupRepository) ListGroupEdges(_ context.Context) ([]domain.SCIMGroupMember, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.SCIMGroupMember, 0)
	for groupID, members := range r.members {
		if group, ok := r.groups[groupID]; !ok || group.DeletedAt.Valid {
			continue
		}
		for _, m := range members {
			if m.MemberType != "Group" {
				continue
			}
			row := m
			row.GroupID = groupID
			out = append(out, row)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].GroupID != out[j].GroupID {
			return out[i].GroupID < out[j].GroupID
		}
		return out[i].MemberID < out[j].MemberID
	})
	return out, nil
}

func (r *MemorySCIMGroupRepository) ListGroupsForMember(_ context.Context, memberID string) ([]domain.SCIMGroup, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.SCIMGroup, 0)
	for groupID, members := range r.members {
		for _, m := range members {
			if m.MemberID != memberID || m.MemberType != "User" {
				continue
			}
			if group, ok := r.groups[groupID]; ok && !group.DeletedAt.Valid {
				out = append(out, *group)
			}
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (r *MemorySCIMGroupRepository) ReplaceMembers(ctx context.Context, groupID string, members []domain.SCIMGroupMember) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.groups[groupID]; !ok {
		return ErrNotFound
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
		rows = append(rows, m)
	}
	r.members[groupID] = rows
	return nil
}

func (r *MemorySCIMGroupRepository) AddMembers(ctx context.Context, groupID string, members []domain.SCIMGroupMember) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.groups[groupID]; !ok {
		return ErrNotFound
	}
	seen := map[string]bool{}
	for _, m := range r.members[groupID] {
		seen[m.MemberType+":"+m.MemberID] = true
	}
	for _, m := range members {
		key := m.MemberType + ":" + m.MemberID
		if seen[key] {
			continue
		}
		seen[key] = true
		m.GroupID = groupID
		r.members[groupID] = append(r.members[groupID], m)
	}
	return nil
}

func (r *MemorySCIMGroupRepository) RemoveMembers(ctx context.Context, groupID, memberID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	members, ok := r.members[groupID]
	if !ok {
		return nil
	}
	kept := members[:0]
	for _, m := range members {
		if m.MemberID != memberID {
			kept = append(kept, m)
		}
	}
	r.members[groupID] = kept
	return nil
}

// 内存 adapter 只服务单测：没有真实事务与策略版本，但必须复用同一套环检测。
func (r *MemorySCIMGroupRepository) CreateWithMembers(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	if err := validateNoCycle(ctx, r, group.ID, members); err != nil {
		return err
	}
	if err := r.Create(ctx, group); err != nil {
		return err
	}
	return r.ReplaceMembers(ctx, group.ID, members)
}

func (r *MemorySCIMGroupRepository) UpdateWithMembers(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	if err := validateNoCycle(ctx, r, group.ID, members); err != nil {
		return err
	}
	if err := r.Update(ctx, group); err != nil {
		return err
	}
	return r.ReplaceMembers(ctx, group.ID, members)
}

func (r *MemorySCIMGroupRepository) ApplyMemberChanges(ctx context.Context, groupID string, changes []domain.MemberChange, group *domain.SCIMGroup) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	// 内存 adapter 没有真实事务：保存变更前成员快照，任一失败按事务回滚语义恢复。
	r.mu.RLock()
	original := append([]domain.SCIMGroupMember(nil), r.members[groupID]...)
	r.mu.RUnlock()
	rollback := func() { _ = r.ReplaceMembers(ctx, groupID, original) }

	touchesGroup := false
	for _, change := range changes {
		switch change.Kind {
		case domain.MemberChangeRemove:
			if err := r.RemoveMembers(ctx, groupID, change.TargetID); err != nil {
				rollback()
				return err
			}
		case domain.MemberChangeAdd:
			if err := r.AddMembers(ctx, groupID, change.Members); err != nil {
				rollback()
				return err
			}
			if hasGroupMember(change.Members) {
				touchesGroup = true
			}
		case domain.MemberChangeReplace:
			if err := r.ReplaceMembers(ctx, groupID, change.Members); err != nil {
				rollback()
				return err
			}
			if hasGroupMember(change.Members) {
				touchesGroup = true
			}
		}
	}
	// 变更全部落地后再校验环：检测看到的是 PATCH 后的最终成员集合（ADMIN-25）。
	if touchesGroup {
		if err := validateGraphNoCycle(ctx, r, groupID, nil); err != nil {
			rollback()
			return err
		}
	}
	if err := r.Update(ctx, group); err != nil {
		rollback()
		return err
	}
	return nil
}

// MemorySCIMUserExtRepository 是 SCIMUserExtRepository 的进程内实现，仅供单元测试。
type MemorySCIMUserExtRepository struct {
	mu   sync.RWMutex
	exts map[string]*domain.SCIMUserExt
}

func NewMemorySCIMUserExtRepository() *MemorySCIMUserExtRepository {
	return &MemorySCIMUserExtRepository{exts: map[string]*domain.SCIMUserExt{}}
}

func (r *MemorySCIMUserExtRepository) GetByUserID(ctx context.Context, userID string) (*domain.SCIMUserExt, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if ext, ok := r.exts[userID]; ok && !ext.DeletedAt.Valid {
		clone := *ext
		return &clone, nil
	}
	return nil, ErrNotFound
}

func (r *MemorySCIMUserExtRepository) GetByExternalID(ctx context.Context, externalID string) (*domain.SCIMUserExt, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ext := range r.exts {
		if !ext.DeletedAt.Valid && ext.ExternalID != nil && *ext.ExternalID == externalID {
			clone := *ext
			return &clone, nil
		}
	}
	return nil, ErrNotFound
}

func (r *MemorySCIMUserExtRepository) Save(ctx context.Context, ext *domain.SCIMUserExt) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ext.ExternalID != nil && *ext.ExternalID != "" {
		for userID, existing := range r.exts {
			if userID != ext.UserID && !existing.DeletedAt.Valid && existing.ExternalID != nil && *existing.ExternalID == *ext.ExternalID {
				return ErrDuplicateCode
			}
		}
	}
	clone := *ext
	if existing, ok := r.exts[ext.UserID]; ok {
		// 版本由 users.version 统一持有，ext 只保存属性；软删行按 GORM 语义恢复。
		clone.CreatedAt = existing.CreatedAt
		clone.DeletedAt = gorm.DeletedAt{}
	} else {
		clone.CreatedAt = time.Now().UTC()
	}
	clone.UpdatedAt = time.Now().UTC()
	*ext = clone
	r.exts[ext.UserID] = &clone
	return nil
}

func (r *MemorySCIMUserExtRepository) Delete(ctx context.Context, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ext, ok := r.exts[userID]
	if !ok || ext.DeletedAt.Valid {
		return ErrNotFound
	}
	now := time.Now().UTC()
	clone := *ext
	clone.DeletedAt = gorm.DeletedAt{Time: now, Valid: true}
	clone.UpdatedAt = now
	r.exts[userID] = &clone
	return nil
}

var _ SCIMGroupRepository = (*MemorySCIMGroupRepository)(nil)
var _ SCIMUserExtRepository = (*MemorySCIMUserExtRepository)(nil)
