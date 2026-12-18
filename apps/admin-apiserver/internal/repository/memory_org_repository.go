package repository

import (
	"context"
	"sort"
	"strings"
	"sync"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository/orgpath"
	"github.com/iam-platform/iam/packages/go/domain"
)

// MemoryOrgRepository 是 OrgRepository 的进程内实现，仅供单元测试使用。
// 生产环境使用 GormOrgRepository。
type MemoryOrgRepository struct {
	mu    sync.RWMutex
	orgs  map[string]*domain.Org
	users map[string]int64 // orgID -> 用户数
}

func NewMemoryOrgRepository() *MemoryOrgRepository {
	return &MemoryOrgRepository{orgs: make(map[string]*domain.Org), users: make(map[string]int64)}
}

func (r *MemoryOrgRepository) SetUserCount(orgID string, n int64) {
	r.mu.Lock()
	r.users[orgID] = n
	r.mu.Unlock()
}

func (r *MemoryOrgRepository) Create(ctx context.Context, org *domain.Org) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.orgs[org.ID]; exists {
		return ErrDuplicateCode
	}
	for _, o := range r.orgs {
		if o.TenantID == org.TenantID && o.Code == org.Code {
			return ErrDuplicateCode
		}
	}
	clone := *org
	r.orgs[org.ID] = &clone
	return nil
}

func (r *MemoryOrgRepository) GetByID(ctx context.Context, id string) (*domain.Org, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	o, ok := r.orgs[id]
	if !ok {
		return nil, ErrNotFound
	}
	clone := *o
	return &clone, nil
}

func (r *MemoryOrgRepository) GetByPath(ctx context.Context, path string) (*domain.Org, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, o := range r.orgs {
		if o.Path == path {
			clone := *o
			return &clone, nil
		}
	}
	return nil, ErrNotFound
}

func (r *MemoryOrgRepository) ListByTenant(ctx context.Context, q string, offset, limit int) ([]domain.Org, error) {
	return r.ListScoped(ctx, datascope.Scope{TenantWide: true}, q, offset, limit)
}

func (r *MemoryOrgRepository) ListScoped(_ context.Context, scope datascope.Scope, q string, offset, limit int) ([]domain.Org, error) {
	if scope.Empty() {
		return []domain.Org{}, nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	needle := strings.ToLower(strings.TrimSpace(q))
	list := make([]domain.Org, 0, len(r.orgs))
	for _, o := range r.orgs {
		if !scope.Allows(o.ID) {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(o.Name), needle) &&
			!strings.Contains(strings.ToLower(o.Code), needle) {
			continue
		}
		list = append(list, *o)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	return paginate(list, offset, limit), nil
}

func (r *MemoryOrgRepository) ListDescendants(ctx context.Context, path string) ([]domain.Org, error) {
	return r.ListDescendantsScoped(ctx, datascope.Scope{TenantWide: true}, path)
}

func (r *MemoryOrgRepository) ListDescendantsScoped(_ context.Context, scope datascope.Scope, path string) ([]domain.Org, error) {
	if scope.Empty() {
		return []domain.Org{}, nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]domain.Org, 0)
	for _, o := range r.orgs {
		if !scope.Allows(o.ID) {
			continue
		}
		if orgpath.IsSelfOrDescendant(o.Path, path) {
			list = append(list, *o)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	return list, nil
}

func (r *MemoryOrgRepository) CountUsers(ctx context.Context, orgID string) (int64, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.users[orgID], nil
}

func (r *MemoryOrgRepository) CountChildren(ctx context.Context, path string) (int64, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var n int64
	for _, o := range r.orgs {
		if orgpath.IsDescendantOf(o.Path, path) {
			n++
		}
	}
	return n, nil
}

func (r *MemoryOrgRepository) Update(ctx context.Context, org *domain.Org) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.orgs[org.ID]; !ok {
		return ErrNotFound
	}
	clone := *org
	r.orgs[org.ID] = &clone
	return nil
}

func (r *MemoryOrgRepository) RewritePaths(ctx context.Context, oldPrefix, newPrefix string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, o := range r.orgs {
		updated := orgpath.RewriteDescendantPath(o.Path, oldPrefix, newPrefix)
		if updated != o.Path {
			clone := *o
			clone.Path = updated
			r.orgs[id] = &clone
		}
	}
	return nil
}

func (r *MemoryOrgRepository) Delete(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.orgs[id]; !ok {
		return ErrNotFound
	}
	delete(r.orgs, id)
	return nil
}

func (r *MemoryOrgRepository) ExistsByCode(ctx context.Context, code string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, o := range r.orgs {
		if o.Code == code {
			return true, nil
		}
	}
	return false, nil
}

// Count 返回组织总数，供测试断言使用。
func (r *MemoryOrgRepository) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.orgs)
}

func paginate(list []domain.Org, offset, limit int) []domain.Org {
	if offset >= len(list) {
		return []domain.Org{}
	}
	end := offset + limit
	if end > len(list) || limit <= 0 {
		end = len(list)
	}
	out := make([]domain.Org, end-offset)
	copy(out, list[offset:end])
	return out
}

var _ OrgRepository = (*MemoryOrgRepository)(nil)
