package webauthn

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// GormCredentialStore 把凭据保存到 webauthn_credentials 表，所有查询经 Store.Scoped 注入 tenant_id。
type GormCredentialStore struct {
	store *db.Store
}

func NewGormCredentialStore(store *db.Store) *GormCredentialStore {
	return &GormCredentialStore{store: store}
}

func (s *GormCredentialStore) List(ctx context.Context, tenantID, userID string) ([]webauthn.Credential, error) {
	scoped, err := credentialQuery(ctx, tenantID, s.store)
	if err != nil {
		return nil, err
	}
	var rows []domain.WebAuthnCredential
	if err := activeCredentials(scoped).Where("user_id = ?", userID).Find(&rows).Error; err != nil {
		return nil, err
	}
	out := make([]webauthn.Credential, 0, len(rows))
	for _, row := range rows {
		var cred webauthn.Credential
		if err := json.Unmarshal([]byte(row.Data), &cred); err != nil {
			return nil, err
		}
		cred.Authenticator.SignCount = row.SignCount
		out = append(out, cred)
	}
	return out, nil
}

func (s *GormCredentialStore) Save(ctx context.Context, tenantID, userID string, cred *webauthn.Credential) error {
	data, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return err
	}
	scoped, err := credentialQuery(ctx, tenantID, s.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	aid := "a_" + base64.RawURLEncoding.EncodeToString(buf)
	return scoped.Transaction(func(tx *gorm.DB) error {
		var user domain.User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, "id = ?", userID).Error; err != nil {
			return err
		}
		if !user.CanAuthenticate() {
			return ErrUserDisabled
		}
		a := domain.Authenticator{ID: aid, TenantID: tenantID, UserID: userID, Kind: "webauthn", Status: domain.AuthenticatorActive, CreatedAt: now, ConfirmedAt: &now}
		if err := tx.Create(&a).Error; err != nil {
			return err
		}
		if err := tx.Create(&domain.WebAuthnCredential{
			ID:              base64.RawURLEncoding.EncodeToString(buf),
			TenantID:        tenantID,
			UserID:          userID,
			AuthenticatorID: aid,
			CredentialID:    cred.ID,
			Data:            string(data),
			SignCount:       cred.Authenticator.SignCount,
			CreatedAt:       now,
		}).Error; err != nil {
			return err
		}
		return tx.Model(&domain.User{}).Where("id = ?", userID).Updates(map[string]any{"mfa_enabled": true, "credential_version": gorm.Expr("credential_version + 1"), "version": gorm.Expr("version + 1")}).Error
	})
}

func (s *GormCredentialStore) Update(ctx context.Context, tenantID, userID string, cred *webauthn.Credential) error {
	scoped, err := credentialQuery(ctx, tenantID, s.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	result := activeCredentials(scoped).Model(&domain.WebAuthnCredential{}).
		Where("user_id = ? AND credential_id = ?", userID, cred.ID).
		Updates(map[string]any{"sign_count": cred.Authenticator.SignCount, "last_used_at": now})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *GormCredentialStore) Delete(ctx context.Context, tenantID, userID string, credentialID []byte) error {
	scoped, err := credentialQuery(ctx, tenantID, s.store)
	if err != nil {
		return err
	}
	return scoped.Transaction(func(tx *gorm.DB) error {
		var user domain.User
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, "id = ?", userID).Error; err != nil {
			return err
		}
		var cred domain.WebAuthnCredential
		if err := tx.Where("user_id = ? AND credential_id = ?", userID, credentialID).First(&cred).Error; err != nil {
			return err
		}
		now := time.Now().UTC()
		res := tx.Model(&domain.Authenticator{}).Where("id = ? AND user_id = ? AND revoked_at IS NULL", cred.AuthenticatorID, userID).Updates(map[string]any{"status": domain.AuthenticatorRevoked, "revoked_at": now})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return nil
		}
		if err := tx.Model(&domain.RecoveryBatch{}).Where("authenticator_id = ? AND revoked_at IS NULL", cred.AuthenticatorID).Update("revoked_at", now).Error; err != nil {
			return err
		}
		var count int64
		if err := tx.Model(&domain.Authenticator{}).Where("user_id = ? AND status = 'active' AND revoked_at IS NULL", userID).Count(&count).Error; err != nil {
			return err
		}
		return tx.Model(&domain.User{}).Where("id = ?", userID).Updates(map[string]any{"mfa_enabled": count > 0, "credential_version": gorm.Expr("credential_version + 1"), "version": gorm.Expr("version + 1")}).Error
	})
}

func activeCredentials(q *gorm.DB) *gorm.DB {
	return q.Where("EXISTS (SELECT 1 FROM authenticators a WHERE a.id = webauthn_credentials.authenticator_id AND a.tenant_id = webauthn_credentials.tenant_id AND a.user_id = webauthn_credentials.user_id AND a.kind = 'webauthn' AND a.status = 'active' AND a.revoked_at IS NULL)")
}

func (s *GormCredentialStore) Exists(ctx context.Context, tenantID string, credentialID []byte) (bool, error) {
	scoped, err := credentialQuery(ctx, tenantID, s.store)
	if err != nil {
		return false, err
	}
	var count int64
	// 只有活跃认证器绑定的凭据才算存在：Delete 通过撤销 authenticator 生效，
	// 若这里只按 credential_id 计数，撤销后凭据仍被误判为可用。
	err = activeCredentials(scoped).Model(&domain.WebAuthnCredential{}).
		Where("credential_id = ?", credentialID).Count(&count).Error
	return count > 0, err
}

// GormUserStore 是 UserStore 的 GORM 实现。
type GormUserStore struct{ store *db.Store }

func NewGormUserStore(store *db.Store) *GormUserStore {
	return &GormUserStore{store: store}
}

func (s *GormUserStore) getBy(ctx context.Context, tenantID, field, value string) (*domain.User, error) {
	scoped, err := credentialQuery(ctx, tenantID, s.store)
	if err != nil {
		return nil, err
	}
	var u domain.User
	// field 由内部固定传入，不接受用户输入。
	err = scoped.Where(field+" = ? AND deleted_at IS NULL", value).First(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &u, err
}

func (s *GormUserStore) GetByID(ctx context.Context, tenantID, userID string) (*domain.User, error) {
	return s.getBy(ctx, tenantID, "id", userID)
}

func (s *GormUserStore) FindByIdentifier(ctx context.Context, tenantID, identifier string) (*domain.User, error) {
	for _, field := range []string{"phone", "email", "username"} {
		u, err := s.getBy(ctx, tenantID, field, identifier)
		if err == nil {
			return u, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}
	return nil, ErrNotFound
}

func (s *GormUserStore) SetMFAEnabled(ctx context.Context, tenantID, userID string, enabled bool) error {
	scoped, err := credentialQuery(ctx, tenantID, s.store)
	if err != nil {
		return err
	}
	return scoped.Model(&domain.User{}).Where("id = ?", userID).Update("mfa_enabled", enabled).Error
}

var (
	_ CredentialStore = (*GormCredentialStore)(nil)
	_ UserStore       = (*GormUserStore)(nil)
)

func credentialQuery(ctx context.Context, tid string, store *db.Store) (*gorm.DB, error) {
	bound, err := db.BindTenant(ctx, tid)
	if err != nil {
		return nil, err
	}
	return db.QueryTenant(bound, store)
}
