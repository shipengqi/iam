package mfa

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// LifecycleStore confirms possession and atomically records OTP consumption.
type LifecycleStore interface {
	SecretStore
	VerifyTOTP(ctx context.Context, tenantID, userID, code string, confirm bool) (bool, error)
}

type GormSecretStore struct {
	store *db.Store
	aead  cipher.AEAD
	now   func() time.Time
}

func NewGormSecretStore(store *db.Store, key []byte) (*GormSecretStore, error) {
	if store == nil || len(key) != 32 {
		return nil, errors.New("mfa: store and 32-byte encryption key are required")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &GormSecretStore{store: store, aead: aead, now: time.Now}, nil
}
func securityID(prefix string) (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}
func securityQuery(tx *gorm.DB, ctx context.Context, tid string) *gorm.DB {
	return tx.Session(&gorm.Session{NewDB: true}).WithContext(ctx).Where("tenant_id = ?", tid)
}
func stateError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotEnrolled
	}
	return response.NewAPIError(response.CodeStateUnavailable, "authenticator state temporarily unavailable", nil)
}
func (s *GormSecretStore) transaction(ctx context.Context, tid, uid string, fn func(*gorm.DB, *domain.User) error) error {
	bound, err := db.BindTenant(ctx, tid)
	if err != nil {
		return err
	}
	err = s.store.Transaction(bound, func(tx *gorm.DB) error {
		var user domain.User
		if err := securityQuery(tx, bound, tid).Clauses(clause.Locking{Strength: "UPDATE"}).First(&user, "id = ?", uid).Error; err != nil {
			return err
		}
		if user.Status != domain.AccountActive {
			return ErrNotEnrolled
		}
		return fn(tx, &user)
	})
	if errors.Is(err, ErrNotEnrolled) || errors.Is(err, ErrInvalidCode) {
		return err
	}
	return stateError(err)
}
func aad(tid, uid, id string) []byte { return []byte(tid + ":" + uid + ":" + id) }
func (s *GormSecretStore) encrypt(tid, uid, id, secret string) (string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return "mfa:v1:" + base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, []byte(secret), aad(tid, uid, id))), nil
}
func (s *GormSecretStore) decrypt(a domain.Authenticator) (string, error) {
	if !strings.HasPrefix(a.SecretCiphertext, "mfa:v1:") {
		return "", errors.New("mfa: plaintext secret refused")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(a.SecretCiphertext, "mfa:v1:"))
	if err != nil {
		return "", err
	}
	if len(raw) < s.aead.NonceSize() {
		return "", errors.New("mfa: invalid ciphertext")
	}
	raw, err = s.aead.Open(nil, raw[:s.aead.NonceSize()], raw[s.aead.NonceSize():], aad(a.TenantID, a.UserID, a.ID))
	return string(raw), err
}
func codeDigest(salt, code string) string {
	sum := sha256.Sum256([]byte(salt + ":" + strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))))
	return hex.EncodeToString(sum[:])
}
func (s *GormSecretStore) Save(ctx context.Context, tid, uid, secret string, codes []string) error {
	id, err := securityID("a_")
	if err != nil {
		return err
	}
	ciphertext, err := s.encrypt(tid, uid, id, secret)
	if err != nil {
		return err
	}
	return s.transaction(ctx, tid, uid, func(tx *gorm.DB, user *domain.User) error {
		now := s.now().UTC()
		// 重绑期间保留旧 active TOTP 与恢复码：用户放弃确认时仍能继续登录。
		// 只替换上一次未完成的 pending，确认成功后才撤销旧 active。
		if err := s.revokeTOTP(tx, ctx, tid, uid, now, domain.AuthenticatorPending, ""); err != nil {
			return err
		}
		a := domain.Authenticator{ID: id, TenantID: tid, UserID: uid, Kind: "totp", Status: domain.AuthenticatorPending, SecretCiphertext: ciphertext, CreatedAt: now}
		if err := securityQuery(tx, ctx, tid).Create(&a).Error; err != nil {
			return err
		}
		if err := s.createBatch(tx, ctx, tid, uid, id, codes, now); err != nil {
			return err
		}
		return securityQuery(tx, ctx, tid).Model(&domain.User{}).Where("id = ?", uid).Updates(map[string]any{"version": gorm.Expr("version + 1")}).Error
	})
}
func (s *GormSecretStore) createBatch(tx *gorm.DB, ctx context.Context, tid, uid, id string, codes []string, now time.Time) error {
	bid, err := securityID("r_")
	if err != nil {
		return err
	}
	b := domain.RecoveryBatch{ID: bid, TenantID: tid, UserID: uid, AuthenticatorID: id, CreatedAt: now}
	if err := securityQuery(tx, ctx, tid).Create(&b).Error; err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, code := range codes {
		normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(code), "-", ""))
		if raw, err := hex.DecodeString(normalized); err != nil || len(raw) < 16 || seen[normalized] {
			return ErrInvalidCode
		}
		seen[normalized] = true
		rid, err := securityID("c_")
		if err != nil {
			return err
		}
		salt, err := securityID("")
		if err != nil {
			return err
		}
		row := domain.RecoveryCode{ID: rid, TenantID: tid, BatchID: bid, Salt: salt, Digest: codeDigest(salt, code)}
		if err := securityQuery(tx, ctx, tid).Create(&row).Error; err != nil {
			return err
		}
	}
	return nil
}
func (s *GormSecretStore) Get(ctx context.Context, tid, uid string) (string, error) {
	bound, err := db.BindTenant(ctx, tid)
	if err != nil {
		return "", err
	}
	q, err := db.QueryTenant(bound, s.store)
	if err != nil {
		return "", stateError(err)
	}
	var a domain.Authenticator
	err = q.Where("user_id = ? AND kind = 'totp' AND status = ? AND revoked_at IS NULL", uid, domain.AuthenticatorActive).First(&a).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return "", nil
	}
	if err != nil {
		return "", stateError(err)
	}
	secret, err := s.decrypt(a)
	return secret, stateError(err)
}
func matchingStep(code, secret string, now time.Time) (int64, bool) {
	step := now.Unix() / 30
	for _, offset := range []int64{0, -1, 1} {
		candidate := step + offset
		ok, err := totp.ValidateCustom(strings.TrimSpace(code), secret, time.Unix(candidate*30, 0), totp.ValidateOpts{Period: 30, Skew: 0, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err == nil && ok {
			return candidate, true
		}
	}
	return 0, false
}
func (s *GormSecretStore) VerifyTOTP(ctx context.Context, tid, uid, code string, confirm bool) (bool, error) {
	ok := false
	err := s.transaction(ctx, tid, uid, func(tx *gorm.DB, user *domain.User) error {
		var a domain.Authenticator
		status := domain.AuthenticatorActive
		if confirm {
			status = domain.AuthenticatorPending
		}
		if err := securityQuery(tx, ctx, tid).Where("user_id = ? AND kind = 'totp' AND status = ? AND revoked_at IS NULL", uid, status).First(&a).Error; err != nil {
			return err
		}
		secret, err := s.decrypt(a)
		if err != nil {
			return err
		}
		now := s.now().UTC()
		step, valid := matchingStep(code, secret, now)
		if !valid || a.LastUsedStep != nil && step <= *a.LastUsedStep {
			return nil
		}
		values := map[string]any{"last_used_step": step}
		if confirm {
			// 先撤销旧 active，再激活 pending：唯一索引要求任一时刻只有一条 active。
			// 两步与代际递增在同一事务内，失败会整体回滚，旧凭据不会被半途删除。
			if err := s.revokeTOTP(tx, ctx, tid, uid, now, domain.AuthenticatorActive, a.ID); err != nil {
				return err
			}
			values["status"] = domain.AuthenticatorActive
			values["confirmed_at"] = now
		}
		if err := securityQuery(tx, ctx, tid).Model(&domain.Authenticator{}).Where("id = ?", a.ID).Updates(values).Error; err != nil {
			return err
		}
		if confirm {
			if err := securityQuery(tx, ctx, tid).Model(&domain.User{}).Where("id = ?", uid).Updates(map[string]any{"mfa_required": true, "mfa_enabled": true, "credential_version": gorm.Expr("credential_version + 1"), "version": gorm.Expr("version + 1")}).Error; err != nil {
				return err
			}
		}
		ok = true
		return nil
	})
	return ok, err
}
func (s *GormSecretStore) ConsumeRecoveryCode(ctx context.Context, tid, uid, code string) (bool, error) {
	ok := false
	err := s.transaction(ctx, tid, uid, func(tx *gorm.DB, user *domain.User) error {
		var batches []domain.RecoveryBatch
		if err := securityQuery(tx, ctx, tid).Where("user_id = ? AND revoked_at IS NULL AND EXISTS (SELECT 1 FROM authenticators a WHERE a.id = recovery_batches.authenticator_id AND a.tenant_id = recovery_batches.tenant_id AND a.user_id = recovery_batches.user_id AND a.status = 'active' AND a.revoked_at IS NULL)", uid).Find(&batches).Error; err != nil {
			return err
		}
		for _, b := range batches {
			var codes []domain.RecoveryCode
			if err := securityQuery(tx, ctx, tid).Where("batch_id = ? AND used_at IS NULL", b.ID).Find(&codes).Error; err != nil {
				return err
			}
			for _, c := range codes {
				if subtle.ConstantTimeCompare([]byte(codeDigest(c.Salt, code)), []byte(c.Digest)) != 1 {
					continue
				}
				result := securityQuery(tx, ctx, tid).Model(&domain.RecoveryCode{}).Where("id = ? AND used_at IS NULL", c.ID).Update("used_at", s.now().UTC())
				if result.Error != nil {
					return result.Error
				}
				ok = result.RowsAffected == 1
				return nil
			}
		}
		return nil
	})
	return ok, err
}

// revokeTOTP 撤销指定状态的 TOTP 及其恢复批次；keepID 非空时保留该认证器。
// 重绑流程用它分别处理 pending 替换和确认后的旧 active 撤销。
func (s *GormSecretStore) revokeTOTP(tx *gorm.DB, ctx context.Context, tid, uid string, now time.Time, status, keepID string) error {
	batches := securityQuery(tx, ctx, tid).Model(&domain.Authenticator{}).Select("id").
		Where("user_id = ? AND kind = 'totp' AND status = ? AND revoked_at IS NULL", uid, status)
	auths := securityQuery(tx, ctx, tid).Model(&domain.Authenticator{}).
		Where("user_id = ? AND kind = 'totp' AND status = ? AND revoked_at IS NULL", uid, status)
	if keepID != "" {
		batches = batches.Where("id <> ?", keepID)
		auths = auths.Where("id <> ?", keepID)
	}
	if err := securityQuery(tx, ctx, tid).Model(&domain.RecoveryBatch{}).
		Where("user_id = ? AND revoked_at IS NULL AND authenticator_id IN (?)", uid, batches).
		Update("revoked_at", now).Error; err != nil {
		return err
	}
	return auths.Updates(map[string]any{"status": domain.AuthenticatorRevoked, "revoked_at": now, "secret_ciphertext": ""}).Error
}

func (s *GormSecretStore) revoke(tx *gorm.DB, ctx context.Context, tid, uid string, now time.Time) error {
	if err := securityQuery(tx, ctx, tid).Model(&domain.RecoveryBatch{}).Where("user_id = ? AND revoked_at IS NULL AND authenticator_id IN (SELECT id FROM authenticators WHERE tenant_id = ? AND user_id = ? AND kind = 'totp')", uid, tid, uid).Update("revoked_at", now).Error; err != nil {
		return err
	}
	return securityQuery(tx, ctx, tid).Model(&domain.Authenticator{}).Where("user_id = ? AND kind = 'totp' AND revoked_at IS NULL", uid).Updates(map[string]any{"status": domain.AuthenticatorRevoked, "revoked_at": now, "secret_ciphertext": ""}).Error
}
func (s *GormSecretStore) Delete(ctx context.Context, tid, uid string) error {
	return s.transaction(ctx, tid, uid, func(tx *gorm.DB, user *domain.User) error {
		var count int64
		if err := securityQuery(tx, ctx, tid).Model(&domain.Authenticator{}).Where("user_id = ? AND kind = 'totp' AND revoked_at IS NULL", uid).Count(&count).Error; err != nil {
			return err
		}
		if count == 0 {
			return nil
		}
		if err := s.revoke(tx, ctx, tid, uid, s.now().UTC()); err != nil {
			return err
		}
		if err := securityQuery(tx, ctx, tid).Model(&domain.Authenticator{}).Where("user_id = ? AND status = 'active' AND revoked_at IS NULL", uid).Count(&count).Error; err != nil {
			return err
		}
		return securityQuery(tx, ctx, tid).Model(&domain.User{}).Where("id = ?", uid).Updates(map[string]any{"mfa_enabled": count > 0, "credential_version": gorm.Expr("credential_version + 1"), "version": gorm.Expr("version + 1")}).Error
	})
}

// Status 返回用户的 TOTP 激活/待确认状态与当前可用恢复码数量。
func (s *GormSecretStore) Status(ctx context.Context, tid, uid string) (Status, error) {
	bound, err := db.BindTenant(ctx, tid)
	if err != nil {
		return Status{}, err
	}
	q, err := db.QueryTenant(bound, s.store)
	if err != nil {
		return Status{}, stateError(err)
	}
	var auths []domain.Authenticator
	if err := q.Where("user_id = ? AND kind = 'totp' AND revoked_at IS NULL", uid).Find(&auths).Error; err != nil {
		return Status{}, stateError(err)
	}
	var out Status
	var activeID string
	for _, a := range auths {
		switch a.Status {
		case domain.AuthenticatorActive:
			out.Enabled = true
			activeID = a.ID
		case domain.AuthenticatorPending:
			out.Pending = true
		}
	}
	if activeID != "" {
		var remaining int64
		err := q.Model(&domain.RecoveryCode{}).
			Joins("JOIN recovery_batches ON recovery_batches.id = recovery_codes.batch_id AND recovery_batches.tenant_id = recovery_codes.tenant_id").
			Where("recovery_batches.user_id = ? AND recovery_batches.authenticator_id = ? AND recovery_batches.revoked_at IS NULL AND recovery_codes.used_at IS NULL",
				uid, activeID).
			Count(&remaining).Error
		if err != nil {
			return Status{}, stateError(err)
		}
		out.RecoveryCodesRemaining = int(remaining)
	}
	return out, nil
}

// ReplaceRecoveryCodes 在事务内撤销当前 active TOTP 认证器的旧恢复码批次并写入新批次。
func (s *GormSecretStore) ReplaceRecoveryCodes(ctx context.Context, tid, uid string, codes []string) error {
	return s.transaction(ctx, tid, uid, func(tx *gorm.DB, user *domain.User) error {
		var active domain.Authenticator
		if err := securityQuery(tx, ctx, tid).
			Where("user_id = ? AND kind = 'totp' AND status = ? AND revoked_at IS NULL", uid, domain.AuthenticatorActive).
			First(&active).Error; err != nil {
			return err
		}
		now := s.now().UTC()
		if err := securityQuery(tx, ctx, tid).Model(&domain.RecoveryBatch{}).
			Where("user_id = ? AND authenticator_id = ? AND revoked_at IS NULL", uid, active.ID).
			Update("revoked_at", now).Error; err != nil {
			return err
		}
		if err := s.createBatch(tx, ctx, tid, uid, active.ID, codes, now); err != nil {
			return err
		}
		return securityQuery(tx, ctx, tid).Model(&domain.User{}).Where("id = ?", uid).
			Update("version", gorm.Expr("version + 1")).Error
	})
}

var (
	_ LifecycleStore  = (*GormSecretStore)(nil)
	_ ManagementStore = (*GormSecretStore)(nil)
)
