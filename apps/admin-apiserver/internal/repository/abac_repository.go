package repository

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/rbac"
	"gorm.io/gorm"
)

// ABACPolicyRepository 提供 ABAC 策略 CRUD（租户隔离）。
type ABACPolicyRepository interface {
	Create(ctx context.Context, policy *domain.ABACPolicy) error
	GetByID(ctx context.Context, id string) (*domain.ABACPolicy, error)
	List(ctx context.Context, q string, offset, limit int) ([]domain.ABACPolicy, error)
	Count(ctx context.Context, q string) (int, error)
	Update(ctx context.Context, policy *domain.ABACPolicy) error
	Delete(ctx context.Context, id string) error
}

// GormABACPolicyStore 同时满足 rbac.ABACPolicyStore（只读加载）与管理面 CRUD。
type GormABACPolicyStore struct {
	store *db.Store
}

func NewGormABACPolicyStore(store *db.Store) *GormABACPolicyStore {
	return &GormABACPolicyStore{store: store}
}

var (
	_ ABACPolicyRepository = (*GormABACPolicyStore)(nil)
	_ rbac.ABACPolicyStore = (*GormABACPolicyStore)(nil)
)

func (r *GormABACPolicyStore) scoped(ctx context.Context) (*gorm.DB, error) {
	if r == nil || r.store == nil {
		return nil, errors.New("abac: store not configured")
	}
	return db.QueryTenant(ctx, r.store)
}

func (r *GormABACPolicyStore) Create(ctx context.Context, policy *domain.ABACPolicy) error {
	if _, err := tenantForDeclared(ctx, policy.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "abac_repository.Create", []string{policy.ID}, func(ctx context.Context) error {
		scoped, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		return scoped.Create(policy).Error

	})
}

func (r *GormABACPolicyStore) GetByID(ctx context.Context, id string) (*domain.ABACPolicy, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var policy domain.ABACPolicy
	if err := scoped.Where("id = ?", id).First(&policy).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &policy, nil
}

func (r *GormABACPolicyStore) List(ctx context.Context, q string, offset, limit int) ([]domain.ABACPolicy, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	query := scoped.Model(&domain.ABACPolicy{})
	if q != "" {
		query = query.Where(`name LIKE ? ESCAPE '\' OR resource LIKE ? ESCAPE '\' OR action LIKE ? ESCAPE '\'`, likePattern(q), likePattern(q), likePattern(q))
	}
	var policies []domain.ABACPolicy
	err = query.Order("priority DESC, id").Offset(offset).Limit(limit).Find(&policies).Error
	return policies, err
}

func (r *GormABACPolicyStore) Count(ctx context.Context, q string) (int, error) {
	scoped, err := r.scoped(ctx)
	if err != nil {
		return 0, err
	}
	query := scoped.Model(&domain.ABACPolicy{})
	if q != "" {
		query = query.Where(`name LIKE ? ESCAPE '\' OR resource LIKE ? ESCAPE '\' OR action LIKE ? ESCAPE '\'`, likePattern(q), likePattern(q), likePattern(q))
	}
	var count int64
	err = query.Count(&count).Error
	return int(count), err
}

func (r *GormABACPolicyStore) Update(ctx context.Context, policy *domain.ABACPolicy) error {
	if _, err := tenantForDeclared(ctx, policy.TenantID); err != nil {
		return err
	}
	return uow.New(r.store).Change(ctx, "abac_repository.Update", []string{policy.ID}, func(ctx context.Context) error {
		scoped, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		policy.UpdatedAt = time.Now().UTC()
		return scoped.Model(&domain.ABACPolicy{}).Where("id = ?", policy.ID).Updates(map[string]any{
			"name": policy.Name, "effect": policy.Effect, "resource": policy.Resource, "action": policy.Action,
			"condition_json": policy.ConditionJSON, "priority": policy.Priority, "enabled": policy.Enabled,
			"updated_at": policy.UpdatedAt,
		}).Error

	})
}

func (r *GormABACPolicyStore) Delete(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "abac_repository.Delete", []string{id}, func(ctx context.Context) error {
		scoped, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		return scoped.Where("id = ?", id).Delete(&domain.ABACPolicy{}).Error

	})
}

// LoadABACPolicies 把 JSON 条件树解析为 rbac.ABACPolicy，供 Enforcer 快照加载。
// rbac 端口的 tenantID 只是快照键：必须与 ctx 租户一致，绝不用它覆盖 ctx。
func (r *GormABACPolicyStore) LoadABACPolicies(ctx context.Context, tenantID string) ([]rbac.ABACPolicy, error) {
	if _, err := tenantForDeclared(ctx, tenantID); err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var rows []domain.ABACPolicy
	if err := scoped.Where("enabled = ?", true).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]rbac.ABACPolicy, 0, len(rows))
	for _, row := range rows {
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
