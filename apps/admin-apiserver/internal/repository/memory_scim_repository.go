package repository

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
)

// MemorySCIMGroupRepository 是 SCIMGroupRepository 的纯内存实现（供单元测试使用）。
// 零数据库连接/DryRun 模拟；ListByIDs 返回真实组切片。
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

func (r *MemorySCIMGroupRepository) create(_ context.Context, group *domain.SCIMGroup) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.groups[group.ID]; ok {
		return ErrDuplicateCode
	}
	if group.ExternalID != nil && *group.ExternalID != "" {
		for _, existing := range r.groups {
			if !existing.DeletedAt.Valid && existing.ExternalID != nil && *existing.ExternalID == *group.ExternalID {
				return response.NewAPIError(response.CodeConflict, "externalId already exists", nil)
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

func (r *MemorySCIMGroupRepository) GetByID(_ context.Context, id string) (*domain.SCIMGroup, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	group, ok := r.groups[id]
	if !ok || group.DeletedAt.Valid {
		return nil, ErrNotFound
	}
	clone := *group
	return &clone, nil
}

func (r *MemorySCIMGroupRepository) GetByExternalID(_ context.Context, externalID string) (*domain.SCIMGroup, error) {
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

func (r *MemorySCIMGroupRepository) List(_ context.Context, offset, limit int) ([]domain.SCIMGroup, error) {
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

func (r *MemorySCIMGroupRepository) update(_ context.Context, group *domain.SCIMGroup) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.groups[group.ID]
	if !ok || existing.DeletedAt.Valid {
		return ErrNotFound
	}
	if group.Version != existing.Version {
		return versionConflictError()
	}
	if group.ExternalID != nil && *group.ExternalID != "" {
		for _, other := range r.groups {
			if other.ID != group.ID && !other.DeletedAt.Valid && other.ExternalID != nil && *other.ExternalID == *group.ExternalID {
				return response.NewAPIError(response.CodeConflict, "externalId already exists", nil)
			}
		}
	}
	clone := *group
	clone.Version = existing.Version + 1
	clone.CreatedAt = existing.CreatedAt
	clone.UpdatedAt = time.Now().UTC()
	*group = clone
	r.groups[group.ID] = &clone
	return nil
}

// DeleteVersion 与 GORM 实现同语义：版本仍是读到的那个才删除（expectedVersion<=0 表示无条件）。
func (r *MemorySCIMGroupRepository) DeleteVersion(_ context.Context, id string, expectedVersion int64) error {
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

// ListByIDs 批量读取组展示信息，返回真实 SCIMGroup 切片。
func (r *MemorySCIMGroupRepository) ListByIDs(_ context.Context, ids []string) ([]domain.SCIMGroup, error) {
	if len(ids) == 0 {
		return []domain.SCIMGroup{}, nil
	}
	selected := make(map[string]bool, len(ids))
	for _, id := range ids {
		selected[id] = true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	rows := make([]domain.SCIMGroup, 0, len(ids))
	for id, group := range r.groups {
		if selected[id] && !group.DeletedAt.Valid {
			rows = append(rows, *group)
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}

func (r *MemorySCIMGroupRepository) ListMembers(_ context.Context, groupID string) ([]domain.SCIMGroupMember, error) {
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

func (r *MemorySCIMGroupRepository) ListGroupsForMember(ctx context.Context, memberID string) ([]domain.SCIMGroup, error) {
	byMember, err := r.ListGroupsForMembers(ctx, []string{memberID})
	if err != nil {
		return nil, err
	}
	if groups := byMember[memberID]; groups != nil {
		return groups, nil
	}
	return []domain.SCIMGroup{}, nil
}

func (r *MemorySCIMGroupRepository) ListGroupsForMembers(_ context.Context, memberIDs []string) (map[string][]domain.SCIMGroup, error) {
	out := make(map[string][]domain.SCIMGroup, len(memberIDs))
	if len(memberIDs) == 0 {
		return out, nil
	}
	want := make(map[string]bool, len(memberIDs))
	for _, id := range memberIDs {
		want[id] = true
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for groupID, members := range r.members {
		group, ok := r.groups[groupID]
		if !ok || group.DeletedAt.Valid {
			continue
		}
		seen := make(map[string]bool)
		for _, m := range members {
			if m.MemberType != "User" || !want[m.MemberID] || seen[m.MemberID] {
				continue
			}
			seen[m.MemberID] = true
			out[m.MemberID] = append(out[m.MemberID], *group)
		}
	}
	for memberID := range out {
		sort.Slice(out[memberID], func(i, j int) bool { return out[memberID][i].ID < out[memberID][j].ID })
	}
	return out, nil
}

func (r *MemorySCIMGroupRepository) replaceMembers(_ context.Context, groupID string, members []domain.SCIMGroupMember) error {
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

func (r *MemorySCIMGroupRepository) addMembers(_ context.Context, groupID string, members []domain.SCIMGroupMember) error {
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

func (r *MemorySCIMGroupRepository) removeMembers(_ context.Context, groupID, memberID string) error {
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

func (r *MemorySCIMGroupRepository) CreateWithMembers(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	if err := validateNoCycle(ctx, r, group.ID, members); err != nil {
		return err
	}
	if err := r.create(ctx, group); err != nil {
		return err
	}
	return r.replaceMembers(ctx, group.ID, members)
}

func (r *MemorySCIMGroupRepository) UpdateWithMembers(ctx context.Context, group *domain.SCIMGroup, members []domain.SCIMGroupMember) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	if err := validateNoCycle(ctx, r, group.ID, members); err != nil {
		return err
	}
	if err := r.update(ctx, group); err != nil {
		return err
	}
	return r.replaceMembers(ctx, group.ID, members)
}

func (r *MemorySCIMGroupRepository) ApplyMemberChanges(ctx context.Context, groupID string, changes []domain.MemberChange, group *domain.SCIMGroup) error {
	if group == nil {
		return errors.New("scim: group is required")
	}
	r.mu.RLock()
	original := append([]domain.SCIMGroupMember(nil), r.members[groupID]...)
	r.mu.RUnlock()
	rollback := func() { _ = r.replaceMembers(ctx, groupID, original) }

	touchesGroup := false
	for _, change := range changes {
		switch change.Kind {
		case domain.MemberChangeRemove:
			if err := r.removeMembers(ctx, groupID, change.TargetID); err != nil {
				rollback()
				return err
			}
		case domain.MemberChangeAdd:
			if err := r.addMembers(ctx, groupID, change.Members); err != nil {
				rollback()
				return err
			}
			if hasGroupMember(change.Members) {
				touchesGroup = true
			}
		case domain.MemberChangeReplace:
			if err := r.replaceMembers(ctx, groupID, change.Members); err != nil {
				rollback()
				return err
			}
			if hasGroupMember(change.Members) {
				touchesGroup = true
			}
		}
	}
	if touchesGroup {
		if err := validateGraphNoCycle(ctx, r, groupID, nil); err != nil {
			rollback()
			return err
		}
	}
	if err := r.update(ctx, group); err != nil {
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

func (r *MemorySCIMUserExtRepository) GetByUserID(_ context.Context, userID string) (*domain.SCIMUserExt, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if ext, ok := r.exts[userID]; ok && !ext.DeletedAt.Valid {
		clone := *ext
		return &clone, nil
	}
	return nil, ErrNotFound
}

func (r *MemorySCIMUserExtRepository) ListByUserIDs(_ context.Context, userIDs []string) (map[string]domain.SCIMUserExt, error) {
	out := make(map[string]domain.SCIMUserExt, len(userIDs))
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, id := range userIDs {
		if ext, ok := r.exts[id]; ok && !ext.DeletedAt.Valid {
			out[id] = *ext
		}
	}
	return out, nil
}

func (r *MemorySCIMUserExtRepository) GetByExternalID(_ context.Context, externalID string) (*domain.SCIMUserExt, error) {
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

func (r *MemorySCIMUserExtRepository) Save(_ context.Context, ext *domain.SCIMUserExt) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	clone := *ext
	if existing, ok := r.exts[ext.UserID]; ok {
		clone.CreatedAt = existing.CreatedAt
	} else {
		clone.CreatedAt = now
	}
	clone.UpdatedAt = now
	clone.DeletedAt = gorm.DeletedAt{}
	*ext = clone
	r.exts[ext.UserID] = &clone
	return nil
}

func (r *MemorySCIMUserExtRepository) Delete(_ context.Context, userID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ext, ok := r.exts[userID]; ok && !ext.DeletedAt.Valid {
		now := time.Now().UTC()
		clone := *ext
		clone.DeletedAt = gorm.DeletedAt{Time: now, Valid: true}
		clone.UpdatedAt = now
		r.exts[userID] = &clone
	}
	return nil
}

var _ SCIMGroupRepository = (*MemorySCIMGroupRepository)(nil)
var _ SCIMUserExtRepository = (*MemorySCIMUserExtRepository)(nil)
