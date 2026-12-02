// Package membership owns member lifecycles, their grants and primary affiliation.
package membership

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/uow"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrInvalid = errors.New("membership: invalid transition or assignment")

func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "m_" + hex.EncodeToString(b)
}

// Reconcile preserves unchanged lifecycles and never resumes a suspended member.
// IDs and profiles in the assignment request are not trusted as stored facts.
func Reconcile(current, desired []domain.UserOrg, tenantID, userID string, now time.Time) ([]domain.UserOrg, *string, error) {
	seen := map[string]bool{}
	primaryCount := 0
	for _, d := range desired {
		if d.OrgID == "" || seen[d.OrgID] || (d.TenantID != "" && d.TenantID != tenantID) || (d.UserID != "" && d.UserID != userID) {
			return nil, nil, ErrInvalid
		}
		seen[d.OrgID] = true
		if d.IsPrimary {
			primaryCount++
		}
	}
	if len(desired) > 0 && primaryCount != 1 {
		return nil, nil, ErrInvalid
	}
	byOrg := map[string]int{}
	result := append([]domain.UserOrg(nil), current...)
	for i, m := range result {
		if m.EndedAt == nil {
			byOrg[m.OrgID] = i
		}
	}
	for i, m := range result {
		if m.EndedAt == nil && !seen[m.OrgID] {
			result[i].Status = domain.MembershipEnded
			result[i].EndedAt = &now
			result[i].UpdatedAt = now
		}
		result[i].IsPrimary = false
	}
	var primary *string
	for _, d := range desired {
		i, ok := byOrg[d.OrgID]
		if !ok {
			result = append(result, domain.UserOrg{ID: NewID(), TenantID: tenantID, UserID: userID, OrgID: d.OrgID, Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now})
			i = len(result) - 1
		}
		result[i].IsPrimary = d.IsPrimary
		if d.IsPrimary {
			id := result[i].ID
			primary = &id
		}
	}
	return result, primary, nil
}

type Store struct{ db *db.Store }

func New(store *db.Store) *Store { return &Store{db: store} }

func scoped(tx *gorm.DB, ctx context.Context, tenantID string) *gorm.DB {
	return tx.Session(&gorm.Session{NewDB: true}).WithContext(ctx).Where("tenant_id = ?", tenantID)
}

func (s *Store) Replace(ctx context.Context, userID string, desired []domain.UserOrg) error {
	return uow.New(s.db).Change(ctx, "store.Replace", []string{userID}, func(ctx context.Context) error {
		tenantID, err := db.ResolveTenant(ctx)
		if err != nil {
			return err
		}
		if tenantID == "" {
			return db.ErrTenantContextMissing
		}
		return s.db.Transaction(ctx, func(tx *gorm.DB) error {
			var user domain.User
			if err := scoped(tx, ctx, tenantID).Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, "id = ?", userID).Error; err != nil {
				return err
			}
			for _, d := range desired {
				var org domain.Org
				if err := scoped(tx, ctx, tenantID).First(&org, "id = ?", d.OrgID).Error; err != nil {
					return err
				}
			}
			var old []domain.UserOrg
			if err := scoped(tx, ctx, tenantID).Where("user_id = ?", userID).Find(&old).Error; err != nil {
				return err
			}
			next, primary, err := Reconcile(old, desired, tenantID, userID, time.Now().UTC())
			if err != nil {
				return err
			}
			oldIDs := map[string]domain.UserOrg{}
			for _, m := range old {
				oldIDs[m.ID] = m
			}
			changed := !sameID(user.PrimaryMembershipID, primary)
			// Clear the pointer before ending its referenced lifecycle.
			if changed {
				if err := scoped(tx, ctx, tenantID).Model(&domain.User{}).Where("id = ?", userID).Update("primary_membership_id", nil).Error; err != nil {
					return err
				}
			}
			for _, m := range next {
				previous, existed := oldIDs[m.ID]
				if !existed {
					if err := scoped(tx, ctx, tenantID).Create(&m).Error; err != nil {
						return err
					}
					changed = true
				} else if previous.EndedAt == nil && m.EndedAt != nil {
					if err := scoped(tx, ctx, tenantID).Model(&domain.UserOrg{}).Where("id = ? AND user_id = ?", m.ID, userID).Updates(map[string]any{"status": m.Status, "ended_at": m.EndedAt, "updated_at": m.UpdatedAt}).Error; err != nil {
						return err
					}
					if err := endGrants(tx, ctx, tenantID, userID, m.ID, *m.EndedAt); err != nil {
						return err
					}
					changed = true
				}
			}
			if changed {
				return scoped(tx, ctx, tenantID).Model(&domain.User{}).Where("id = ?", userID).Updates(map[string]any{"primary_membership_id": primary, "version": gorm.Expr("version + 1"), "updated_at": time.Now().UTC()}).Error
			}
			return nil
		})

	})
}

func sameID(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func endGrants(tx *gorm.DB, ctx context.Context, tenantID, userID, id string, now time.Time) error {
	return scoped(tx, ctx, tenantID).Model(&domain.RoleBinding{}).Where("user_id = ? AND membership_id = ? AND revoked_at IS NULL", userID, id).Update("revoked_at", now).Error
}

func (s *Store) List(ctx context.Context, userID string, history bool) ([]domain.UserOrg, error) {
	q, err := db.QueryTenant(ctx, s.db)
	if err != nil {
		return nil, err
	}
	var user domain.User
	if err := q.First(&user, "id = ?", userID).Error; err != nil {
		return nil, err
	}
	q = q.Where("user_id = ?", userID)
	if !history {
		q = q.Where("ended_at IS NULL")
	}
	var result []domain.UserOrg
	if err := q.Order("created_at, id").Find(&result).Error; err != nil {
		return nil, err
	}
	for i := range result {
		result[i].IsPrimary = user.PrimaryMembershipID != nil && *user.PrimaryMembershipID == result[i].ID && result[i].EndedAt == nil
	}
	return result, nil
}

// TransitionByIDScoped resolves the owning user from the authoritative member
// row before delegating to TransitionScoped. The scope recheck still happens
// inside the writing transaction, so this lookup cannot widen authority.
func (s *Store) TransitionByIDScoped(ctx context.Context, id, status string, allowed func(string) bool) error {
	q, err := db.QueryTenant(ctx, s.db)
	if err != nil {
		return err
	}
	var member domain.UserOrg
	if err := q.First(&member, "id = ?", id).Error; err != nil {
		return err
	}
	return s.TransitionScoped(ctx, member.UserID, id, status, allowed)
}

// AddScoped creates exactly one new membership for an existing account. It
// never replaces other organizations, never resumes a suspended lifecycle and
// is idempotent when an active membership already exists. The organization and
// the caller's scope are both rechecked inside the writing transaction.
func (s *Store) AddScoped(ctx context.Context, userID, orgID string, allowed func(string) bool) error {
	return uow.New(s.db).Change(ctx, "store.AddScoped", []string{userID, orgID}, func(ctx context.Context) error {
		tenantID, err := db.ResolveTenant(ctx)
		if err != nil {
			return err
		}
		if tenantID == "" || strings.TrimSpace(orgID) == "" {
			return ErrInvalid
		}
		return s.db.Transaction(ctx, func(tx *gorm.DB) error {
			var user domain.User
			if err := scoped(tx, ctx, tenantID).Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, "id = ?", userID).Error; err != nil {
				return err
			}
			var org domain.Org
			if err := scoped(tx, ctx, tenantID).First(&org, "id = ? AND status = ?", orgID, "active").Error; err != nil {
				return err
			}
			if allowed != nil && !allowed(orgID) {
				return ErrScope
			}
			var existing []domain.UserOrg
			if err := scoped(tx, ctx, tenantID).Where("user_id = ? AND org_id = ? AND ended_at IS NULL", userID, orgID).Find(&existing).Error; err != nil {
				return err
			}
			if len(existing) > 0 {
				if existing[0].Status != domain.MembershipActive {
					return ErrInvalid
				}
				return nil
			}
			now := time.Now().UTC()
			member := domain.UserOrg{
				ID: NewID(), TenantID: tenantID, UserID: userID, OrgID: orgID,
				Status: domain.MembershipActive, CreatedAt: now, UpdatedAt: now,
			}
			if err := scoped(tx, ctx, tenantID).Create(&member).Error; err != nil {
				return err
			}
			changes := map[string]any{"version": gorm.Expr("version + 1"), "updated_at": now}
			if user.PrimaryMembershipID == nil || *user.PrimaryMembershipID == "" {
				changes["primary_membership_id"] = member.ID
			}
			return scoped(tx, ctx, tenantID).Model(&domain.User{}).Where("id = ?", userID).Updates(changes).Error
		})
	})
}

// ErrScope means the member belongs to an organization outside the caller's
// authoritative data scope. It is distinct from ErrInvalid so handlers can
// map it to not-found without leaking out-of-scope relationships.
var ErrScope = errors.New("membership: outside authorized scope")

// Transition never changes shared credentials or a different member lifecycle.
func (s *Store) Transition(ctx context.Context, userID, id, status string) error {
	return s.TransitionScoped(ctx, userID, id, status, nil)
}

// TransitionScoped repeats the scope check inside the same locked transaction
// that changes the member, so an org move or revocation racing the request
// cannot be used to widen authority after the route decision.
func (s *Store) TransitionScoped(ctx context.Context, userID, id, status string, allowed func(string) bool) error {
	return uow.New(s.db).Change(ctx, "store.Transition", []string{userID, id}, func(ctx context.Context) error {
		if status != domain.MembershipActive && status != domain.MembershipSuspended && status != domain.MembershipEnded {
			return ErrInvalid
		}
		tenantID, err := db.ResolveTenant(ctx)
		if err != nil {
			return err
		}
		if tenantID == "" {
			return db.ErrTenantContextMissing
		}
		return s.db.Transaction(ctx, func(tx *gorm.DB) error {
			var user domain.User
			if err := scoped(tx, ctx, tenantID).Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, "id = ?", userID).Error; err != nil {
				return err
			}
			var member domain.UserOrg
			if err := scoped(tx, ctx, tenantID).Clauses(clause.Locking{Strength: "UPDATE"}).Where("user_id = ?", userID).First(&member, "id = ?", id).Error; err != nil {
				return err
			}
			if allowed != nil && !allowed(member.OrgID) {
				return ErrScope
			}
			if member.Status == status {
				return nil
			}
			if member.EndedAt != nil {
				return ErrInvalid
			}
			now := time.Now().UTC()
			values := map[string]any{"status": status, "updated_at": now}
			if status == domain.MembershipEnded {
				values["ended_at"] = now
				if user.PrimaryMembershipID != nil && *user.PrimaryMembershipID == id {
					if err := scoped(tx, ctx, tenantID).Model(&domain.User{}).Where("id = ?", userID).Update("primary_membership_id", nil).Error; err != nil {
						return err
					}
				}
				if err := endGrants(tx, ctx, tenantID, userID, id, now); err != nil {
					return err
				}
			}
			if err := scoped(tx, ctx, tenantID).Model(&domain.UserOrg{}).Where("id = ?", id).Updates(values).Error; err != nil {
				return err
			}
			return scoped(tx, ctx, tenantID).Model(&domain.User{}).Where("id = ?", userID).Updates(map[string]any{"version": gorm.Expr("version + 1"), "updated_at": now}).Error
		})

	})
}

// ActiveMembershipPredicate is the one definition of a membership row being in
// force: it has not ended and its status is active. Callers pass the table
// alias they need ("m" inside a subquery, "" on the outer query).
func ActiveMembershipPredicate(alias string) (string, []any) {
	if alias != "" {
		alias += "."
	}
	return alias + "ended_at IS NULL AND " + alias + "status = ?", []any{domain.MembershipActive}
}

// ActiveMembership constrains q to current membership rows. Write-time member
// lookup and read-time grant evaluation both use this predicate.
func ActiveMembership(q *gorm.DB, alias string) *gorm.DB {
	clause, args := ActiveMembershipPredicate(alias)
	return q.Where(clause, args...)
}

// EffectiveBindings is shared by auth and admin policy readers. A member source
// must match the tenant, user and granting organization, including inheritance.
func EffectiveBindings(q *gorm.DB) *gorm.DB {
	active, activeArgs := ActiveMembershipPredicate("m")
	var args []any
	args = append(args, time.Now().UTC())
	args = append(args, activeArgs...)
	return q.Where("EXISTS (SELECT 1 FROM roles r WHERE r.tenant_id = role_bindings.tenant_id AND r.id = role_bindings.role_id AND r.deleted_at IS NULL AND ((r.scope_type = 'tenant' AND role_bindings.source_type = 'tenant' AND COALESCE(role_bindings.org_id, '') = '' AND role_bindings.membership_id IS NULL AND NOT role_bindings.inherit) OR (r.scope_type = 'organization' AND role_bindings.source_type = 'membership' AND COALESCE(role_bindings.org_id, '') <> '' AND (COALESCE(r.org_id, '') = '' OR r.org_id = role_bindings.org_id))))").Where(
		"role_bindings.revoked_at IS NULL AND (role_bindings.expires_at IS NULL OR role_bindings.expires_at > ?) AND ((COALESCE(role_bindings.org_id, '') = '' AND role_bindings.membership_id IS NULL) OR EXISTS (SELECT 1 FROM user_orgs m WHERE m.id = role_bindings.membership_id AND m.tenant_id = role_bindings.tenant_id AND m.user_id = role_bindings.user_id AND m.org_id = role_bindings.org_id AND "+active+"))",
		args...)
}
