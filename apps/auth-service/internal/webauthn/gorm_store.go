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
)

// GormCredentialStore 把凭据保存到 webauthn_credentials 表，所有查询经 Store.Scoped 注入 tenant_id。
type GormCredentialStore struct {
	store *db.Store
}

func NewGormCredentialStore(store *db.Store) *GormCredentialStore {
	return &GormCredentialStore{store: store}
}

func (s *GormCredentialStore) List(ctx context.Context, tenantID, userID string) ([]webauthn.Credential, error) {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return nil, err
	}
	var rows []domain.WebAuthnCredential
	if err := scoped.Where("user_id = ?", userID).Find(&rows).Error; err != nil {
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
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return scoped.Create(&domain.WebAuthnCredential{
		ID:           base64.RawURLEncoding.EncodeToString(buf),
		TenantID:     tenantID,
		UserID:       userID,
		CredentialID: cred.ID,
		Data:         string(data),
		SignCount:    cred.Authenticator.SignCount,
		CreatedAt:    now,
	}).Error
}

func (s *GormCredentialStore) Update(ctx context.Context, tenantID, userID string, cred *webauthn.Credential) error {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	result := scoped.Model(&domain.WebAuthnCredential{}).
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
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return err
	}
	return scoped.Where("user_id = ? AND credential_id = ?", userID, credentialID).
		Delete(&domain.WebAuthnCredential{}).Error
}

func (s *GormCredentialStore) Exists(ctx context.Context, tenantID string, credentialID []byte) (bool, error) {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return false, err
	}
	var count int64
	err = scoped.Model(&domain.WebAuthnCredential{}).
		Where("credential_id = ?", credentialID).Count(&count).Error
	return count > 0, err
}

// GormUserStore 是 UserStore 的 GORM 实现。
type GormUserStore struct{ store *db.Store }

func NewGormUserStore(store *db.Store) *GormUserStore {
	return &GormUserStore{store: store}
}

func (s *GormUserStore) getBy(ctx context.Context, tenantID, field, value string) (*domain.User, error) {
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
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
	scoped, err := db.QueryTenant(domain.WithTenant(ctx, tenantID), s.store)
	if err != nil {
		return err
	}
	return scoped.Model(&domain.User{}).Where("id = ?", userID).Update("mfa_enabled", enabled).Error
}

var (
	_ CredentialStore = (*GormCredentialStore)(nil)
	_ UserStore       = (*GormUserStore)(nil)
)
