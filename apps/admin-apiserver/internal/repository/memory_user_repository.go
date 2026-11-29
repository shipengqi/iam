package repository

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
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
			if b.OrgID == orgID {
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
	r.users[u.ID] = &clone
	u.Version = clone.Version
	return nil
}

func (r *MemoryUserRepository) Delete(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok {
		return ErrNotFound
	}
	now := time.Now()
	clone := *u
	clone.DeletedAt = gorm.DeletedAt{Time: now, Valid: true}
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
	clone := make([]domain.UserOrg, len(bindings))
	copy(clone, bindings)
	r.orgs[userID] = clone
	return nil
}

func (r *MemoryUserRepository) GetOrgs(ctx context.Context, userID string) ([]domain.UserOrg, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	bindings := r.orgs[userID]
	out := make([]domain.UserOrg, len(bindings))
	copy(out, bindings)
	return out, nil
}

var _ UserRepository = (*MemoryUserRepository)(nil)
