package repository

import (
	"context"
	"encoding/json"
	"sort"
	"sync"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// MemoryABACPolicyStore 进程内实现，供单测使用。
type MemoryABACPolicyStore struct {
	mu       sync.RWMutex
	policies map[string]*domain.ABACPolicy
}

func NewMemoryABACPolicyStore() *MemoryABACPolicyStore {
	return &MemoryABACPolicyStore{policies: map[string]*domain.ABACPolicy{}}
}

var (
	_ ABACPolicyRepository = (*MemoryABACPolicyStore)(nil)
	_ rbac.ABACPolicyStore = (*MemoryABACPolicyStore)(nil)
)

func (r *MemoryABACPolicyStore) Create(_ context.Context, policy *domain.ABACPolicy) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.policies[policy.ID]; ok {
		return ErrDuplicateCode
	}
	clone := *policy
	r.policies[policy.ID] = &clone
	return nil
}

func (r *MemoryABACPolicyStore) GetByID(_ context.Context, id string) (*domain.ABACPolicy, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	policy, ok := r.policies[id]
	if !ok {
		return nil, ErrNotFound
	}
	clone := *policy
	return &clone, nil
}

func (r *MemoryABACPolicyStore) List(_ context.Context, offset, limit int) ([]domain.ABACPolicy, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.ABACPolicy, 0, len(r.policies))
	for _, policy := range r.policies {
		out = append(out, *policy)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	if offset >= len(out) {
		return []domain.ABACPolicy{}, nil
	}
	end := offset + limit
	if end > len(out) {
		end = len(out)
	}
	return out[offset:end], nil
}

func (r *MemoryABACPolicyStore) Count(context.Context) (int, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.policies), nil
}

func (r *MemoryABACPolicyStore) Update(_ context.Context, policy *domain.ABACPolicy) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.policies[policy.ID]; !ok {
		return ErrNotFound
	}
	clone := *policy
	r.policies[policy.ID] = &clone
	return nil
}

func (r *MemoryABACPolicyStore) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.policies, id)
	return nil
}

func (r *MemoryABACPolicyStore) LoadABACPolicies(context.Context, string) ([]rbac.ABACPolicy, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]rbac.ABACPolicy, 0, len(r.policies))
	for _, row := range r.policies {
		if !row.Enabled {
			continue
		}
		conditions := map[string]any{}
		if row.ConditionJSON != "" {
			if err := json.Unmarshal([]byte(row.ConditionJSON), &conditions); err != nil {
				return nil, err
			}
		}
		out = append(out, rbac.ABACPolicy{
			ID: row.ID, TenantID: row.TenantID, Name: row.Name, Effect: row.Effect,
			Resource: row.Resource, Action: row.Action, Conditions: conditions,
			Priority: row.Priority, Enabled: row.Enabled,
		})
	}
	return out, nil
}
