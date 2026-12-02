package repository

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"gorm.io/gorm"
)

// MemberRepository answers member queries inside an already derived data
// scope. The scope is a required argument: forgetting it fails closed instead
// of falling back to a whole-tenant query.
type MemberRepository interface {
	ListScoped(ctx context.Context, scope datascope.Scope, orgID string, offset, limit int) ([]domain.User, error)
	CountScoped(ctx context.Context, scope datascope.Scope, orgID string) (int64, error)
	GetScoped(ctx context.Context, scope datascope.Scope, userID string) (*domain.User, error)
	MembershipsInScope(ctx context.Context, scope datascope.Scope, userID string) ([]domain.UserOrg, error)
	RolesInScope(ctx context.Context, scope datascope.Scope, userID string) ([]string, error)
	TransitionMembership(ctx context.Context, scope datascope.Scope, membershipID, status string) error
	AddMembership(ctx context.Context, scope datascope.Scope, userID, orgID string) error
}

type GormMemberRepository struct {
	store   *db.Store
	members *membership.Store
}

func NewGormMemberRepository(store *db.Store) *GormMemberRepository {
	return &GormMemberRepository{store: store, members: membership.New(store)}
}

func memberQuery(ctx context.Context, store *db.Store, scope datascope.Scope, orgID string) (*gorm.DB, error) {
	if orgID != "" && !scope.Allows(orgID) {
		return nil, ErrNotFound
	}
	spec, err := db.TenantOf(ctx, "users")
	if err != nil {
		return nil, err
	}
	q, err := store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	// A tenant-wide listing with no org filter sees every account, including
	// one without a membership. Any other shape filters through the membership
	// relation and therefore needs the join here; the predicate owns the rest.
	if scope.TenantWide && orgID == "" {
		return q, nil
	}
	q = q.Joins("JOIN user_orgs m ON m.user_id = users.id AND m.tenant_id = users.tenant_id")
	q, err = datascope.ScopePredicate(q, scope, "m.org_id", "m")
	if err != nil {
		return nil, mapNoRows(err)
	}
	if orgID != "" {
		q = q.Where("m.org_id = ?", orgID)
	}
	return q, nil
}

// mapNoRows translates the shared predicate's sentinel into this repository's
// not-found error. Each method keeps its own empty-result contract, but the
// decision comes from one predicate.
func mapNoRows(err error) error {
	if errors.Is(err, datascope.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func (r *GormMemberRepository) ListScoped(ctx context.Context, scope datascope.Scope, orgID string, offset, limit int) ([]domain.User, error) {
	q, err := memberQuery(ctx, r.store, scope, orgID)
	if err != nil {
		return nil, err
	}
	var list []domain.User
	err = q.Distinct("users.*").Order("users.created_at DESC, users.id").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

func (r *GormMemberRepository) CountScoped(ctx context.Context, scope datascope.Scope, orgID string) (int64, error) {
	q, err := memberQuery(ctx, r.store, scope, orgID)
	if err != nil {
		return 0, err
	}
	var total int64
	err = q.Distinct("users.id").Model(&domain.User{}).Count(&total).Error
	return total, err
}

// activeMembership is the correlated EXISTS relation used by single-row
// reads. It shares the scope predicate with the collection joins.
func activeMembership(ctx context.Context, store *db.Store, scope datascope.Scope) (*gorm.DB, error) {
	spec, err := db.TenantOf(ctx, "user_orgs")
	if err != nil {
		return nil, err
	}
	q, err := store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	q = q.Table("user_orgs").Select("1").
		Where("user_orgs.user_id = users.id AND user_orgs.tenant_id = users.tenant_id")
	return datascope.ScopePredicate(q, scope, "user_orgs.org_id", "user_orgs")
}

func (r *GormMemberRepository) GetScoped(ctx context.Context, scope datascope.Scope, userID string) (*domain.User, error) {
	if userID == "" {
		return nil, ErrNotFound
	}
	spec, err := db.TenantOf(ctx, "users")
	if err != nil {
		return nil, err
	}
	q, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	if !scope.TenantWide {
		active, err := activeMembership(ctx, r.store, scope)
		if err != nil {
			return nil, mapNoRows(err)
		}
		q = q.Where("EXISTS (?)", active)
	}
	var u domain.User
	if err := q.First(&u, "users.id = ?", userID).Error; err != nil {
		if isNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &u, nil
}

func (r *GormMemberRepository) MembershipsInScope(ctx context.Context, scope datascope.Scope, userID string) ([]domain.UserOrg, error) {
	q, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var user domain.User
	if err := q.Select("id, primary_membership_id").First(&user, "id = ?", userID).Error; err != nil {
		if isNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	q = q.Where("user_id = ?", userID)
	q, err = datascope.ScopePredicate(q, scope, "user_orgs.org_id", "user_orgs")
	if err != nil {
		if errors.Is(err, datascope.ErrNoRows) {
			// A collection read has no single row to 404 on.
			return []domain.UserOrg{}, nil
		}
		return nil, err
	}
	var out []domain.UserOrg
	if err := q.Order("created_at, id").Find(&out).Error; err != nil {
		return nil, err
	}
	for i := range out {
		out[i].IsPrimary = user.PrimaryMembershipID != nil && *user.PrimaryMembershipID == out[i].ID
	}
	return out, nil
}

func (r *GormMemberRepository) RolesInScope(ctx context.Context, scope datascope.Scope, userID string) ([]string, error) {
	spec, err := db.TenantOf(ctx, "role_bindings")
	if err != nil {
		return nil, err
	}
	q, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	q = q.Model(&domain.RoleBinding{})
	var rows []struct {
		Code string `gorm:"column:code"`
	}
	q = membership.EffectiveBindings(q).
		Select("roles.code AS code").
		Joins("JOIN roles ON roles.id = role_bindings.role_id AND roles.tenant_id = role_bindings.tenant_id").
		Where("role_bindings.user_id = ?", userID)
	// EffectiveBindings already constrains the active membership source; there
	// is no second ended_at rule to add at this call site.
	q, err = datascope.ScopePredicate(q, scope, "role_bindings.org_id", "")
	if err != nil {
		if errors.Is(err, datascope.ErrNoRows) {
			return []string{}, nil
		}
		return nil, err
	}
	err = q.Group("roles.code").Order("roles.code").Scan(&rows).Error
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.Code)
	}
	return out, nil
}

func (r *GormMemberRepository) TransitionMembership(ctx context.Context, scope datascope.Scope, membershipID, status string) error {
	if scope.Empty() && !scope.TenantWide {
		return ErrNotFound
	}
	allowed := func(orgID string) bool { return scope.Allows(orgID) }
	return r.members.TransitionByIDScoped(ctx, membershipID, status, allowed)
}

func (r *GormMemberRepository) AddMembership(ctx context.Context, scope datascope.Scope, userID, orgID string) error {
	if scope.Empty() && !scope.TenantWide {
		return ErrNotFound
	}
	return r.members.AddScoped(ctx, userID, orgID, scope.Allows)
}

var _ MemberRepository = (*GormMemberRepository)(nil)
