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

func delegationFacts(q *gorm.DB, tid string, e domain.RoleDelegation) (domain.RoleBinding, map[string]string, error) {
	fresh := func() *gorm.DB {
		return q.Session(&gorm.Session{NewDB: true, Context: q.Statement.Context}).Where("tenant_id = ?", tid)
	}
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
	var orgs []domain.Org
	if err := fresh().Where("status = 'active'").Find(&orgs).Error; err != nil {
		return b, nil, err
	}
	paths := map[string]string{}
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
	source := rbac.Scope{TenantID: tid, Type: sourceScope, OrgID: b.OrgID, Inherit: b.Inherit}
	target := rbac.Scope{TenantID: tid, Type: e.ScopeType, OrgID: e.OrgID, Inherit: e.Inherit}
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
			if _, _, err := delegationFacts(tx, tid, *e); err != nil {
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
	q, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var entries []domain.RoleDelegation
	if err := q.Where("revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", time.Now().UTC()).Find(&entries).Error; err != nil {
		return nil, err
	}
	out := []domain.RoleDelegation{}
	for _, e := range entries {
		b, _, err := delegationFacts(q, tid, e)
		if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, ErrDelegationScope) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if b.UserID == userID {
			out = append(out, e)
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
