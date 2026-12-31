package repository

import (
	"context"
	"errors"
	"strings"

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
	ListScoped(ctx context.Context, scope datascope.Scope, orgID, q, status string, offset, limit int) ([]domain.User, error)
	CountScoped(ctx context.Context, scope datascope.Scope, orgID, q, status string) (int64, error)
	GetScoped(ctx context.Context, scope datascope.Scope, userID string) (*domain.User, error)
	MembershipsForUsers(ctx context.Context, scope datascope.Scope, userIDs []string) (map[string][]domain.UserOrg, error)
	RolesForUsers(ctx context.Context, scope datascope.Scope, userIDs []string) (map[string][]string, error)
	TransitionMembership(ctx context.Context, scope datascope.Scope, membershipID, status string) error
	AddMembership(ctx context.Context, scope datascope.Scope, userID, orgID string) error
	ReplaceMemberships(ctx context.Context, scope datascope.Scope, userID string, desired []domain.UserOrg) error
}

type GormMemberRepository struct {
	store   *db.Store
	members *membership.Store
}

func NewGormMemberRepository(store *db.Store) *GormMemberRepository {
	return &GormMemberRepository{store: store, members: membership.New(store)}
}

func memberQuery(ctx context.Context, store *db.Store, scope datascope.Scope, orgID, search, status string) (*gorm.DB, error) {
	if orgID != "" && !scope.Allows(orgID) {
		return nil, ErrNotFound
	}
	spec, err := db.TenantOf(ctx, "users")
	if err != nil {
		return nil, err
	}
	query, err := store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	// A tenant-wide listing with no org filter sees every account, including
	// one without a membership. Any other shape filters through the membership
	// relation and therefore needs the join here; the predicate owns the rest.
	if !scope.TenantWide || orgID != "" {
		query = query.Joins("JOIN user_orgs m ON m.user_id = users.id AND m.tenant_id = users.tenant_id")
		query, err = datascope.ScopePredicate(query, scope, "m.org_id", "m")
		if err != nil {
			return nil, mapNoRows(err)
		}
		if orgID != "" {
			query = query.Where("m.org_id = ?", orgID)
		}
	}
	// users.status is the account lifecycle column (domain.User.Status); the
	// API still accepts "disabled" as a synonym for the suspended state.
	switch status {
	case "active":
		query = query.Where("users.status = ?", "active")
	case "suspended", "disabled":
		query = query.Where("users.status = ?", "suspended")
	}
	if search = strings.TrimSpace(search); search != "" {
		like := likePattern(search)
		query = query.Where(`users.display_name LIKE ? ESCAPE '\' OR users.username LIKE ? ESCAPE '\' OR users.email LIKE ? ESCAPE '\' OR users.phone LIKE ? ESCAPE '\' OR users.id LIKE ? ESCAPE '\'`,
			like, like, like, like, like)
	}
	return query, nil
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

func (r *GormMemberRepository) ListScoped(ctx context.Context, scope datascope.Scope, orgID, q, status string, offset, limit int) ([]domain.User, error) {
	query, err := memberQuery(ctx, r.store, scope, orgID, q, status)
	if err != nil {
		return nil, err
	}
	var list []domain.User
	err = query.Distinct("users.*").Order("users.created_at DESC, users.id").Offset(offset).Limit(limit).Find(&list).Error
	return list, err
}

func (r *GormMemberRepository) CountScoped(ctx context.Context, scope datascope.Scope, orgID, q, status string) (int64, error) {
	query, err := memberQuery(ctx, r.store, scope, orgID, q, status)
	if err != nil {
		return 0, err
	}
	var total int64
	err = query.Distinct("users.id").Model(&domain.User{}).Count(&total).Error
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

type membershipRow struct {
	domain.UserOrg
	PrimaryMembershipID *string `gorm:"column:primary_membership_id"`
}

// MembershipsForUsers 用一次查询取回整页用户的可见成员关系，并在同一行里
// 带上账号的 primary_membership_id；不再逐用户回查账号。
func (r *GormMemberRepository) MembershipsForUsers(ctx context.Context, scope datascope.Scope, userIDs []string) (map[string][]domain.UserOrg, error) {
	out := map[string][]domain.UserOrg{}
	if len(userIDs) == 0 || scope.Empty() {
		return out, nil
	}
	spec, err := db.TenantOf(ctx, "user_orgs")
	if err != nil {
		return nil, err
	}
	q, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	// The tenant predicate must be table-qualified: this query joins users,
	// which also has a tenant_id column.
	q = q.Model(&domain.UserOrg{}).
		Select("user_orgs.*, users.primary_membership_id AS primary_membership_id").
		Joins("JOIN users ON users.id = user_orgs.user_id AND users.tenant_id = user_orgs.tenant_id").
		Where("user_orgs.user_id IN ?", userIDs)
	// Ended memberships must never appear in MemberView or PrimaryOrgID (D1 §3).
	q, err = datascope.ScopePredicate(q, scope, "user_orgs.org_id", "user_orgs")
	if err != nil {
		if errors.Is(err, datascope.ErrNoRows) {
			return out, nil
		}
		return nil, err
	}
	var rows []membershipRow
	if err := q.Order("user_orgs.user_id, user_orgs.created_at, user_orgs.id").Find(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		entry := row.UserOrg
		entry.IsPrimary = row.PrimaryMembershipID != nil && *row.PrimaryMembershipID == row.ID
		out[entry.UserID] = append(out[entry.UserID], entry)
	}
	return out, nil
}

type roleRow struct {
	UserID string `gorm:"column:user_id"`
	Code   string `gorm:"column:code"`
}

// RolesForUsers 用一次查询取回整页用户在角色查询范围内的角色；调用方必须
// 传入独立推导的 role scope，而不是成员可见范围。
func (r *GormMemberRepository) RolesForUsers(ctx context.Context, scope datascope.Scope, userIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(userIDs) == 0 || scope.Empty() {
		return out, nil
	}
	spec, err := db.TenantOf(ctx, "role_bindings")
	if err != nil {
		return nil, err
	}
	q, err := r.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	var rows []roleRow
	q = membership.EffectiveBindings(q.Model(&domain.RoleBinding{})).
		Select("role_bindings.user_id AS user_id, roles.code AS code").
		Joins("JOIN roles ON roles.id = role_bindings.role_id AND roles.tenant_id = role_bindings.tenant_id").
		Where("role_bindings.user_id IN ?", userIDs)
	// 与 ListBindings 共用同一继承作用域谓词：普通绑定看命中组织，继承绑定仅在整棵子树
	// 均落入调用方可见范围时才可观测，避免把覆盖范围外子树的继承角色泄漏给下级管理员。
	if !scope.TenantWide {
		if orgReadScopeEmpty(scope) {
			return out, nil
		}
		q = bindingScopePredicate(q, scope)
	}
	if err := q.Group("role_bindings.user_id, roles.code").
		Order("role_bindings.user_id, roles.code").Scan(&rows).Error; err != nil {
		return nil, err
	}
	for _, row := range rows {
		out[row.UserID] = append(out[row.UserID], row.Code)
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
	return r.store.Within(ctx, nil, func(ctx context.Context) error {
		if err := datascope.NewGate(datascope.New(r.store)).RequireTenantWide(ctx, "addMembership", "member assignment requires tenant-level authority"); err != nil {
			return err
		}
		return r.members.AddScoped(ctx, userID, orgID, scope.Allows)
	})
}

// ReplaceMemberships rechecks assignment authority within the same transaction
// as account locking, organization validation, lifecycle changes and outbox.
func (r *GormMemberRepository) ReplaceMemberships(ctx context.Context, scope datascope.Scope, userID string, desired []domain.UserOrg) error {
	if !scope.TenantWide {
		return membership.ErrScope
	}
	return r.store.Within(ctx, nil, func(ctx context.Context) error {
		if err := datascope.NewGate(datascope.New(r.store)).RequireTenantWide(ctx, "setUserOrgs", "member assignment requires tenant-level authority"); err != nil {
			return err
		}
		return r.members.Replace(ctx, userID, desired)
	})
}

var _ MemberRepository = (*GormMemberRepository)(nil)
