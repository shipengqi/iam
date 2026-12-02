// Package platformauth owns platform provenance, bootstrap and current grants.
package platformauth

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrForbidden = errors.New("platform: operation is not authorized")
var ErrInitialized = errors.New("platform: already initialized; bootstrap cannot reset an account or grant")
var ErrLastAdministrator = errors.New("platform: cannot revoke the last effective superadmin")

type Store struct{ store *db.Store }

func New(store *db.Store) *Store { return &Store{store: store} }

type Authority struct {
	Platform   bool
	Allowed    bool
	Superadmin bool
}

func (s *Store) system(ctx context.Context) (*gorm.DB, error) {
	spec, err := db.System("independent platform identity and current grants")
	if err != nil {
		return nil, err
	}
	q, err := s.store.Query(ctx, spec)
	if err != nil {
		return nil, err
	}
	// A transaction may carry business tenant filters. Platform provenance uses
	// its own explicit predicates on an isolated statement, with the same ConnPool.
	return q.Session(&gorm.Session{NewDB: true, Context: q.Statement.Context}), nil
}

// Authorize reads current platform provenance and grants, never role codes or
// token role claims. The caller has already authenticated the identity domain.
func (s *Store) Authorize(ctx context.Context, identityTenant, userID, targetTenant, capability string) (Authority, error) {
	ctx, err := db.BindTenant(ctx, identityTenant)
	if err != nil {
		return Authority{}, err
	}
	q, err := s.system(ctx)
	if err != nil {
		return Authority{}, err
	}
	var identity domain.Tenant
	if err := q.Unscoped().First(&identity, "id = ?", identityTenant).Error; err != nil {
		return Authority{}, err
	}
	if identity.Kind != domain.TenantPlatform {
		return Authority{}, nil
	}
	a := Authority{Platform: true}
	if targetTenant != "" {
		var target domain.Tenant
		if err := q.Unscoped().First(&target, "id = ?", targetTenant).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return a, nil
			}
			return Authority{}, err
		}
		if target.Kind == domain.TenantPlatform && capability == "tenant.manage" {
			capability = "platform.manage"
		}
		if target.Region != "" && target.Region != identity.Region {
			return a, nil
		}
	}
	var count int64
	err = q.Table("platform_accounts a").Joins("JOIN platform_domains d ON d.tenant_id=a.tenant_id").Joins("JOIN tenants t ON t.id=d.tenant_id").Joins("JOIN users u ON u.tenant_id=a.tenant_id AND u.id=a.user_id").
		Where("d.id = 'platform' AND a.tenant_id = ? AND a.user_id = ? AND t.kind = ? AND t.status = 'active' AND t.deleted_at IS NULL AND u.status = 'active' AND u.deleted_at IS NULL", identityTenant, userID, domain.TenantPlatform).Count(&count).Error
	if err != nil || count == 0 {
		return a, err
	}
	// A platform subject never falls back to business RBAC if its grants are gone.
	var grants []domain.PlatformGrant
	err = q.Where("tenant_id = ? AND user_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", identityTenant, userID, time.Now().UTC()).Find(&grants).Error
	if err != nil {
		return Authority{}, err
	}
	for _, g := range grants {
		if g.Capability == "superadmin" && g.TargetTenantID == nil {
			a.Superadmin = true
			a.Allowed = true
		}
		if g.Capability == capability && (g.TargetTenantID == nil || *g.TargetTenantID == targetTenant) {
			a.Allowed = true
		}
	}
	return a, nil
}

type Bootstrap struct{ TenantID, TenantCode, UserID, Username, PasswordHash, Region string }

// Initialize is an operator-only creation transaction. It never adopts existing
// business identities and a repeat cannot restore revoked authority.
func (s *Store) Initialize(ctx context.Context, b Bootstrap) error {
	if !domain.IsSystemCall(ctx) || b.TenantID == "" || b.TenantCode == "" || b.UserID == "" || b.Username == "" || len(b.PasswordHash) != 60 || !strings.HasPrefix(b.PasswordHash, "$2") {
		return ErrForbidden
	}
	return s.store.Transaction(ctx, func(tx *gorm.DB) error {
		var n int64
		if err := tx.Model(&domain.PlatformDomain{}).Count(&n).Error; err != nil {
			return err
		}
		if n != 0 {
			return ErrInitialized
		}
		cfg := domain.DefaultTenantConfig()
		cfg.Auth.RequireMFA = true
		cfg.Auth.AllowRegister = false
		cfg.Auth.PasswordGrant = false
		auth, pw, login, err := cfg.ToJSON()
		if err != nil {
			return err
		}
		tenant := domain.Tenant{ID: b.TenantID, Code: b.TenantCode, Name: "Platform management", Kind: domain.TenantPlatform, Region: b.Region, Status: domain.AccountActive, AuthPolicy: auth, PasswordPolicy: pw, LoginPolicy: login}
		// INSERT rather than upsert: a colliding business domain/account is rejected.
		if err := tx.Create(&tenant).Error; err != nil {
			return err
		}
		if err := tx.Create(&domain.PlatformDomain{ID: "platform", TenantID: b.TenantID}).Error; err != nil {
			return err
		}
		user := domain.User{ID: b.UserID, TenantID: b.TenantID, Username: b.Username, PasswordHash: b.PasswordHash, Status: domain.AccountActive, MFARequired: true, CredentialVersion: 1}
		if err := tx.Create(&user).Error; err != nil {
			return err
		}
		if err := tx.Create(&domain.PlatformAccount{TenantID: b.TenantID, UserID: b.UserID, CreatedAt: time.Now().UTC()}).Error; err != nil {
			return err
		}
		return tx.Create(&domain.PlatformGrant{ID: membership.NewID(), TenantID: b.TenantID, UserID: b.UserID, Capability: "superadmin", CreatedAt: time.Now().UTC()}).Error
	})
}

// manage serializes platform grant changes on the domain row and rechecks the
// authenticated manager inside the transaction. Business CRUD cannot call this
// successfully using a business user or a same-named role.
func (s *Store) manage(ctx context.Context, action string, affected []string, fn func(*gorm.DB, string) error) error {
	return uow.New(s.store).Change(ctx, action, affected, func(ctx context.Context) error {
		tid, ok := domain.TenantIDFromContext(ctx)
		uid, uok := domain.UserIDFromContext(ctx)
		if !ok || !uok || domain.IsSystemCall(ctx) {
			return ErrForbidden
		}
		return s.store.Transaction(ctx, func(tx *gorm.DB) error {
			fresh := func() *gorm.DB { return tx.Session(&gorm.Session{NewDB: true, Context: ctx}) }
			var d domain.PlatformDomain
			if err := fresh().Clauses(clause.Locking{Strength: "UPDATE"}).First(&d, "id = ? AND tenant_id = ?", "platform", tid).Error; err != nil {
				return ErrForbidden
			}
			a, err := s.Authorize(ctx, tid, uid, tid, "platform.grants.manage")
			if err != nil {
				return err
			}
			if !a.Allowed {
				return ErrForbidden
			}
			if err := fn(tx, tid); err != nil {
				return err
			}
			return nil
		})

	})
}

func (s *Store) CreateAccount(ctx context.Context, user domain.User) error {
	return s.manage(ctx, "platform.account.create", []string{user.ID}, func(tx *gorm.DB, tid string) error {
		if user.TenantID != tid || user.ID == "" || user.Username == "" || len(user.PasswordHash) != 60 || !strings.HasPrefix(user.PasswordHash, "$2") {
			return ErrForbidden
		}
		// All account fields except credentials and display name have server defaults.
		u := domain.User{ID: user.ID, TenantID: tid, Username: user.Username, DisplayName: user.DisplayName, PasswordHash: user.PasswordHash, Status: domain.AccountActive, MFARequired: true, CredentialVersion: 1}
		if err := tx.Create(&u).Error; err != nil {
			return err
		}
		return tx.Create(&domain.PlatformAccount{TenantID: tid, UserID: u.ID, CreatedAt: time.Now().UTC()}).Error
	})
}

func (s *Store) Grant(ctx context.Context, g domain.PlatformGrant) error {
	g.ID = membership.NewID()
	return s.manage(ctx, "platform.grant.create", []string{g.ID, g.UserID}, func(tx *gorm.DB, tid string) error {
		if g.TenantID != tid || g.UserID == "" || (g.Capability != "superadmin" && g.Capability != "tenant.manage" && g.Capability != "platform.manage" && g.Capability != "platform.grants.manage") || (g.Capability != "tenant.manage" && g.TargetTenantID != nil) {
			return ErrForbidden
		}
		if g.TargetTenantID != nil {
			var t domain.Tenant
			if err := tx.Session(&gorm.Session{NewDB: true, Context: ctx}).First(&t, "id = ? AND kind = ?", *g.TargetTenantID, domain.TenantBusiness).Error; err != nil {
				return ErrForbidden
			}
		}
		g.RevokedAt = nil
		g.CreatedAt = time.Now().UTC()
		return tx.Create(&g).Error
	})
}

func (s *Store) Revoke(ctx context.Context, id string) error {
	return s.manage(ctx, "platform.grant.revoke", []string{id}, func(tx *gorm.DB, tid string) error {
		q := tx.Session(&gorm.Session{NewDB: true, Context: ctx})
		var g domain.PlatformGrant
		if err := q.First(&g, "id = ? AND tenant_id = ?", id, tid).Error; err != nil {
			return err
		}
		if g.RevokedAt != nil {
			return nil
		}
		if g.Capability == "superadmin" {
			var n int64
			if err := q.Table("platform_grants g").Joins("JOIN users u ON u.id=g.user_id AND u.tenant_id=g.tenant_id").Where("g.tenant_id = ? AND g.id <> ? AND g.capability = 'superadmin' AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > ?) AND u.status = 'active' AND u.deleted_at IS NULL", tid, id, time.Now().UTC()).Count(&n).Error; err != nil {
				return err
			}
			if n == 0 {
				return ErrLastAdministrator
			}
		}
		return q.Model(&domain.PlatformGrant{}).Where("id = ? AND tenant_id = ?", id, tid).Update("revoked_at", time.Now().UTC()).Error
	})
}
