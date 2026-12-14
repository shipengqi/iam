package repository

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"time"

	"github.com/google/uuid"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/rbac"
	"gorm.io/gorm"
)

// Catalog storage does not authorize publishing or grant/revoke actions. D2
// composes those action checks with this model's role/source/scope invariants.
type GormRoleDelegationRepository struct{ store *db.Store }

func NewGormRoleDelegationRepository(store *db.Store) *GormRoleDelegationRepository {
	return &GormRoleDelegationRepository{store}
}

var ErrDelegationScope = errors.New("delegation: invalid source, role or complete scope")

type delegationFactsQuery struct {
	q     *gorm.DB
	tid   string
	paths map[string]string
}

func (f *delegationFactsQuery) fresh() *gorm.DB {
	return f.q.Session(&gorm.Session{NewDB: true, Context: f.q.Statement.Context}).Where("tenant_id = ?", f.tid)
}

// Check 验证委托源绑定、角色与目标 scope，并按需加载目标组织路径。
func (f *delegationFactsQuery) Check(e domain.RoleDelegation) (domain.RoleBinding, map[string]string, error) {
	fresh := f.fresh
	var b domain.RoleBinding
	if err := membership.EffectiveBindings(fresh()).First(&b, "id = ?", e.DelegateBindingID).Error; err != nil {
		return b, nil, err
	}
	var role domain.Role
	if err := fresh().First(&role, "id = ?", e.RoleID).Error; err != nil {
		return b, nil, err
	}
	if e.ScopeType != role.ScopeType || (role.OrgID != "" && role.OrgID != e.OrgID) {
		return b, nil, ErrDelegationScope
	}
	if f.paths == nil {
		f.paths = map[string]string{}
	}
	paths := f.paths
	var orgs []domain.Org
	// Descendant inheritance needs both the source and target paths. Loading
	// only the target made every child-org delegation fail its own containment
	// check, because Scope.Allows looks up s.OrgID separately.
	ids := []string{e.OrgID}
	if b.OrgID != "" && b.OrgID != e.OrgID {
		ids = append(ids, b.OrgID)
	}
	missing := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := paths[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		if err := fresh().Where("status = 'active' AND id IN ?", missing).Find(&orgs).Error; err != nil {
			return b, nil, err
		}
	}
	for _, o := range orgs {
		paths[o.ID] = o.Path
	}
	if e.ScopeType == domain.ScopeOrganization {
		if _, ok := paths[e.OrgID]; !ok {
			return b, nil, ErrDelegationScope
		}
	}
	sourceScope := domain.ScopeTenant
	if b.SourceType == domain.BindingMembership {
		sourceScope = domain.ScopeOrganization
	}
	source := rbac.Scope{TenantID: f.tid, Type: sourceScope, OrgID: b.OrgID, Inherit: b.Inherit}
	target := rbac.Scope{TenantID: f.tid, Type: e.ScopeType, OrgID: e.OrgID, Inherit: e.Inherit}
	if !source.Contains(target, paths) {
		return b, nil, ErrDelegationScope
	}
	return b, paths, nil
}

func (r *GormRoleDelegationRepository) Create(ctx context.Context, e *domain.RoleDelegation) error {
	return uow.New(r.store).Change(ctx, "role_delegation_repository.Create", []string{e.RoleID, e.DelegateBindingID}, func(ctx context.Context) error {
		tid, err := tenantForDeclared(ctx, e.TenantID)
		if err != nil {
			return err
		}
		return r.store.Transaction(ctx, func(tx *gorm.DB) error {
			if _, _, err := (&delegationFactsQuery{q: tx, tid: tid}).Check(*e); err != nil {
				return err
			}
			e.ID = uuid.NewString()
			e.RevokedAt = nil
			e.CreatedAt = time.Now().UTC()
			return tx.Create(e).Error
		})

	})
}
func (r *GormRoleDelegationRepository) Get(ctx context.Context, id string) (*domain.RoleDelegation, error) {
	q, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var e domain.RoleDelegation
	if err := q.First(&e, "id = ? AND revoked_at IS NULL", id).Error; err != nil {
		return nil, err
	}
	return &e, nil
}

func (r *GormRoleDelegationRepository) ForUser(ctx context.Context, userID string) ([]domain.RoleDelegation, error) {
	tid, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	// JOIN 查询必须把租户谓词限定到 role_delegations，否则 role_bindings
	// 同样有 tenant_id，PostgreSQL 会报 ambiguous column。
	spec, err := db.TenantOf(ctx, "role_delegations")
	if err != nil {
		return nil, err
	}
	q, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	// 一次 join 锁定目标用户的有效委托；不再全租户扫描后逐条回查 binding。
	var entries []domain.RoleDelegation
	err = q.Table("role_delegations").
		Select("role_delegations.*").
		Joins("JOIN role_bindings b ON b.id = role_delegations.delegate_binding_id AND b.tenant_id = role_delegations.tenant_id").
		Where("role_delegations.revoked_at IS NULL AND (role_delegations.expires_at IS NULL OR role_delegations.expires_at > ?)", time.Now().UTC()).
		Where("b.user_id = ?", userID).
		Find(&entries).Error
	if err != nil {
		return nil, err
	}
	out := make([]domain.RoleDelegation, 0, len(entries))
	facts := &delegationFactsQuery{q: q, tid: tid, paths: map[string]string{}}
	for _, e := range entries {
		if _, _, err := facts.Check(e); err == nil {
			out = append(out, e)
		} else if !errors.Is(err, gorm.ErrRecordNotFound) && !errors.Is(err, ErrDelegationScope) {
			return nil, err
		}
	}
	return out, nil
}
func (r *GormRoleDelegationRepository) Revoke(ctx context.Context, id string) error {
	return uow.New(r.store).Change(ctx, "role_delegation_repository.Revoke", []string{id}, func(ctx context.Context) error {
		q, err := db.QueryTenant(ctx, r.store)
		if err != nil {
			return err
		}
		return q.Model(&domain.RoleDelegation{}).Where("id = ? AND revoked_at IS NULL", id).Update("revoked_at", time.Now().UTC()).Error

	})
}
