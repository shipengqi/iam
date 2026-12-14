package repository

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/domain/credentialgeneration"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"gorm.io/gorm"
)

// MemoryUserRepository 是 UserRepository 的进程内实现，仅供单元测试。
type MemoryUserRepository struct {
	mu      sync.RWMutex
	users   map[string]*domain.User
	byPhone map[string]string
	byEmail map[string]string
	byName  map[string]string
	orgs    map[string][]domain.UserOrg
	order   []string
}

func NewMemoryUserRepository() *MemoryUserRepository {
	return &MemoryUserRepository{
		users:   map[string]*domain.User{},
		byPhone: map[string]string{}, byEmail: map[string]string{}, byName: map[string]string{},
		orgs: map[string][]domain.UserOrg{},
	}
}

func (r *MemoryUserRepository) Create(ctx context.Context, u *domain.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.users[u.ID]; ok {
		return ErrDuplicateCode
	}
	for _, existing := range r.users {
		if existing.Phone != "" && u.Phone != "" && existing.Phone == u.Phone {
			return ErrDuplicateCode
		}
		if existing.Email != "" && u.Email != "" && existing.Email == u.Email {
			return ErrDuplicateCode
		}
		if existing.Username != "" && u.Username != "" && existing.Username == u.Username {
			return ErrDuplicateCode
		}
	}
	if u.Version == 0 {
		u.Version = 1 // 与数据库列 DEFAULT 1 一致；GORM Create 也会回填该默认值。
	}
	clone := *u
	r.users[u.ID] = &clone
	if u.CredentialVersion == 0 {
		u.CredentialVersion = 1
		clone.CredentialVersion = 1
	}
	if u.Phone != "" {
		r.byPhone[u.Phone] = u.ID
	}
	if u.Email != "" {
		r.byEmail[u.Email] = u.ID
	}
	if u.Username != "" {
		r.byName[u.Username] = u.ID
	}
	r.order = append(r.order, u.ID)
	return nil
}

// CreateWithOrgs 保持单测仓储与 Gorm 仓储同形；真实事务语义只在 Gorm 实现中。
func (r *MemoryUserRepository) CreateWithOrgs(ctx context.Context, u *domain.User,
	bindings []domain.UserOrg, _ json.RawMessage) (*domain.User, error) {
	if err := r.Create(ctx, u); err != nil {
		return nil, err
	}
	if len(bindings) > 0 {
		if err := r.SetOrgs(ctx, u.ID, bindings); err != nil {
			return nil, err
		}
	}
	stored, err := r.GetByID(ctx, u.ID)
	if err == nil {
		*u = *stored
	}
	return stored, err
}

func (r *MemoryUserRepository) GetByID(ctx context.Context, id string) (*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	u, ok := r.users[id]
	if !ok || u.DeletedAt.Valid {
		return nil, ErrNotFound
	}
	clone := *u
	return &clone, nil
}

// ListByIDs 批量读取指定用户，跳过已软删记录。
func (r *MemoryUserRepository) ListByIDs(_ context.Context, ids []string) ([]domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.User, 0, len(ids))
	for _, id := range ids {
		if u, ok := r.users[id]; ok && !u.DeletedAt.Valid {
			out = append(out, *u)
		}
	}
	return out, nil
}

func (r *MemoryUserRepository) getByIndex(index map[string]string, value string) (*domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	id, ok := index[value]
	if !ok {
		return nil, ErrNotFound
	}
	u, ok := r.users[id]
	if !ok || u.DeletedAt.Valid {
		return nil, ErrNotFound
	}
	clone := *u
	return &clone, nil
}

func (r *MemoryUserRepository) GetByPhone(ctx context.Context, phone string) (*domain.User, error) {
	return r.getByIndex(r.byPhone, phone)
}
func (r *MemoryUserRepository) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	return r.getByIndex(r.byEmail, email)
}
func (r *MemoryUserRepository) GetByUsername(ctx context.Context, username string) (*domain.User, error) {
	return r.getByIndex(r.byName, username)
}

func (r *MemoryUserRepository) List(ctx context.Context, offset, limit int) ([]domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0, len(r.order))
	for i := len(r.order) - 1; i >= 0; i-- {
		if u := r.users[r.order[i]]; u != nil && !u.DeletedAt.Valid {
			ids = append(ids, r.order[i])
		}
	}
	return r.slice(ids, offset, limit), nil
}

func (r *MemoryUserRepository) ListByOrg(ctx context.Context, orgID string, offset, limit int) ([]domain.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ids := make([]string, 0)
	for userID, bindings := range r.orgs {
		for _, b := range bindings {
			if b.OrgID == orgID && b.EndedAt == nil {
				if u := r.users[userID]; u != nil && !u.DeletedAt.Valid {
					ids = append(ids, userID)
				}
			}
		}
	}
	sort.Strings(ids)
	return r.slice(ids, offset, limit), nil
}

func (r *MemoryUserRepository) slice(ids []string, offset, limit int) []domain.User {
	if offset >= len(ids) {
		return []domain.User{}
	}
	end := offset + limit
	if end > len(ids) || limit <= 0 {
		end = len(ids)
	}
	out := make([]domain.User, 0, end-offset)
	for _, id := range ids[offset:end] {
		out = append(out, *r.users[id])
	}
	return out
}

func (r *MemoryUserRepository) Update(ctx context.Context, u *domain.User) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, ok := r.users[u.ID]
	if !ok || old.DeletedAt.Valid {
		return ErrNotFound
	}
	if old.Version != u.Version {
		return versionConflictError()
	}
	// 更新索引
	if old.Phone != u.Phone {
		if old.Phone != "" {
			delete(r.byPhone, old.Phone)
		}
		if u.Phone != "" {
			r.byPhone[u.Phone] = u.ID
		}
	}
	if old.Email != u.Email {
		if old.Email != "" {
			delete(r.byEmail, old.Email)
		}
		if u.Email != "" {
			r.byEmail[u.Email] = u.ID
		}
	}
	if old.Username != u.Username {
		if old.Username != "" {
			delete(r.byName, old.Username)
		}
		if u.Username != "" {
			r.byName[u.Username] = u.ID
		}
	}
	clone := *u
	clone.Version++ // 与 GORM 的 version + 1 对齐，调用方实体也同步到新版本。
	clone.CredentialVersion, _ = credentialgeneration.Next(*old, *u)
	clone.PrimaryMembershipID = old.PrimaryMembershipID
	r.users[u.ID] = &clone
	u.Version = clone.Version
	u.CredentialVersion = clone.CredentialVersion
	return nil
}

func (r *MemoryUserRepository) Delete(ctx context.Context, id string) error {
	return r.DeleteVersion(ctx, id, 0)
}

// DeleteVersion 与 GORM 实现同语义：版本不匹配时不写入并返回冲突。
func (r *MemoryUserRepository) DeleteVersion(ctx context.Context, id string, expectedVersion int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok || u.DeletedAt.Valid {
		return ErrNotFound
	}
	if expectedVersion > 0 && u.Version != expectedVersion {
		return ErrVersionConflict
	}
	now := time.Now()
	clone := *u
	clone.DeletedAt = gorm.DeletedAt{Time: now, Valid: true}
	clone.CredentialVersion++
	clone.Version++
	r.users[id] = &clone
	if u.Phone != "" {
		delete(r.byPhone, u.Phone)
	}
	if u.Email != "" {
		delete(r.byEmail, u.Email)
	}
	if u.Username != "" {
		delete(r.byName, u.Username)
	}
	return nil
}

func (r *MemoryUserRepository) existsIn(index map[string]string, value string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := index[value]
	return ok
}
func (r *MemoryUserRepository) ExistsByPhone(ctx context.Context, phone string) (bool, error) {
	return r.existsIn(r.byPhone, phone), nil
}
func (r *MemoryUserRepository) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	return r.existsIn(r.byEmail, email), nil
}
func (r *MemoryUserRepository) ExistsByUsername(ctx context.Context, username string) (bool, error) {
	return r.existsIn(r.byName, username), nil
}

func (r *MemoryUserRepository) SetOrgs(ctx context.Context, userID string, bindings []domain.UserOrg) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.users[userID]; !ok {
		return ErrNotFound
	}
	user := r.users[userID]
	oldPrimary := user.PrimaryMembershipID
	old := r.orgs[userID]
	next, primary, err := membership.Reconcile(r.orgs[userID], bindings, user.TenantID, userID, time.Now().UTC())
	if err != nil {
		return err
	}
	r.orgs[userID] = next
	user.PrimaryMembershipID = primary
	changed := len(old) != len(next) || (oldPrimary == nil) != (primary == nil) || oldPrimary != nil && primary != nil && *oldPrimary != *primary
	if !changed {
		for i, m := range old {
			if m.Status != next[i].Status {
				changed = true
				break
			}
		}
	}
	if changed {
		user.Version++
	}
	return nil
}

func (r *MemoryUserRepository) GetOrgs(ctx context.Context, userID string) ([]domain.UserOrg, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.UserOrg, 0)
	for _, m := range r.orgs[userID] {
		if m.EndedAt == nil {
			out = append(out, m)
		}
	}
	return out, nil
}

func (r *MemoryUserRepository) MembershipHistory(ctx context.Context, userID string) ([]domain.UserOrg, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]domain.UserOrg(nil), r.orgs[userID]...), nil
}
func (r *MemoryUserRepository) SetMembershipStatus(ctx context.Context, userID, id, status string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if status != domain.MembershipActive && status != domain.MembershipSuspended && status != domain.MembershipEnded {
		return membership.ErrInvalid
	}
	for i, m := range r.orgs[userID] {
		if m.ID != id {
			continue
		}
		if m.Status == status {
			return nil
		}
		if m.EndedAt != nil {
			return membership.ErrInvalid
		}
		now := time.Now().UTC()
		m.Status = status
		m.UpdatedAt = now
		if status == domain.MembershipEnded {
			m.EndedAt = &now
			m.IsPrimary = false
			if u := r.users[userID]; u.PrimaryMembershipID != nil && *u.PrimaryMembershipID == id {
				u.PrimaryMembershipID = nil
			}
		}
		r.orgs[userID][i] = m
		r.users[userID].Version++
		return nil
	}
	return ErrNotFound
}

var _ UserRepository = (*MemoryUserRepository)(nil)
