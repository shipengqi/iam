package mfa

import (
	"encoding/hex"
	"errors"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestB1PersistentAuthenticatorsAndRecovery(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store, err := NewGormSecretStore(db.New(gdb), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	store.now = func() time.Time { return now }
	manager := NewManager("IAM", store)
	enrollment, err := manager.Enroll(ctx, tid, uid, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(enrollment.RecoveryCodes) != 10 {
		t.Fatal("wrong recovery batch size")
	}
	for _, code := range enrollment.RecoveryCodes {
		raw, err := hex.DecodeString(strings.ReplaceAll(code, "-", ""))
		if err != nil || len(raw) != 16 {
			t.Fatal("recovery code lost entropy")
		}
	}
	var auth domain.Authenticator
	if err := gdb.Where("tenant_id = ? AND user_id = ?", tid, uid).First(&auth).Error; err != nil {
		t.Fatal(err)
	}
	if auth.Status != domain.AuthenticatorPending || auth.SecretCiphertext == enrollment.Secret || !strings.HasPrefix(auth.SecretCiphertext, "mfa:v1:") {
		t.Fatal("secret not encrypted or pending not retained")
	}
	if secret, err := store.Get(ctx, tid, uid); err != nil || secret != "" {
		t.Fatal("pending authenticator exposed as active")
	}
	if ok, err := store.ConsumeRecoveryCode(ctx, tid, uid, enrollment.RecoveryCodes[0]); err != nil || ok {
		t.Fatal("pending recovery batch accepted")
	}
	code, _ := totp.GenerateCode(enrollment.Secret, now)
	if err := gdb.Callback().Update().Before("gorm:update").Register("b1:fail-confirm", func(tx *gorm.DB) {
		if tx.Statement.Table == "users" {
			tx.AddError(errors.New("injected final failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	err = manager.Confirm(ctx, tid, uid, code)
	_ = gdb.Callback().Update().Remove("b1:fail-confirm")
	if err == nil {
		t.Fatal("confirmation failure accepted")
	}
	if err := gdb.First(&auth, "id = ?", auth.ID).Error; err != nil {
		t.Fatal(err)
	}
	if auth.Status != domain.AuthenticatorPending || auth.LastUsedStep != nil {
		t.Fatal("confirmation failure partially consumed OTP")
	}
	if err := manager.Confirm(ctx, tid, uid, code); err != nil {
		t.Fatal(err)
	}
	if err := manager.Verify(ctx, tid, uid, code); !errors.Is(err, ErrInvalidCode) {
		t.Fatal("confirmation OTP was replayed")
	}
	var successes atomic.Int32
	var failures atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := store.ConsumeRecoveryCode(ctx, tid, uid, enrollment.RecoveryCodes[0])
			if err != nil {
				failures.Add(1)
			}
			if ok {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 || failures.Load() != 0 {
		t.Fatalf("concurrent recovery: successes=%d errors=%d", successes.Load(), failures.Load())
	}
	var rows []domain.RecoveryCode
	if err := gdb.Where("tenant_id = ?", tid).Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Salt == "" || len(row.Digest) != 64 || strings.Contains(row.Digest, enrollment.RecoveryCodes[0]) {
			t.Fatal("recovery code not stored as salted verifier")
		}
	}
	// A restart, global generation increment and the old 90-day cleanup boundary
	// must not destroy unused backup codes.
	now = now.Add(91 * 24 * time.Hour)
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Update("credential_version", gorm.Expr("credential_version + 1")).Error; err != nil {
		t.Fatal(err)
	}
	restarted, _ := NewGormSecretStore(db.New(gdb), make([]byte, 32))
	restarted.now = store.now
	if ok, err := restarted.ConsumeRecoveryCode(ctx, tid, uid, enrollment.RecoveryCodes[1]); err != nil || !ok {
		t.Fatal("unused backup code disappeared")
	}
	wrongKey := make([]byte, 32)
	wrongKey[0] = 1
	wrong, _ := NewGormSecretStore(db.New(gdb), wrongKey)
	_, err = wrong.VerifyTOTP(ctx, tid, uid, "123456", false)
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeStateUnavailable {
		t.Fatal("unreadable secret did not fail closed")
	}
	replacement, err := manager.Enroll(ctx, tid, uid, "alice")
	if err != nil {
		t.Fatal(err)
	}
	code, _ = totp.GenerateCode(replacement.Secret, now)
	if err := manager.Confirm(ctx, tid, uid, code); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.ConsumeRecoveryCode(ctx, tid, uid, enrollment.RecoveryCodes[2]); err != nil || ok {
		t.Fatal("old recovery batch revived")
	}
	if err := gdb.Callback().Update().Before("gorm:update").Register("b1:fail-revoke", func(tx *gorm.DB) {
		if tx.Statement.Table == "users" {
			tx.AddError(errors.New("injected revoke failure"))
		}
	}); err != nil {
		t.Fatal(err)
	}
	err = manager.Disable(ctx, tid, uid)
	_ = gdb.Callback().Update().Remove("b1:fail-revoke")
	if err == nil {
		t.Fatal("failed revoke returned success")
	}
	if ok, err := store.ConsumeRecoveryCode(ctx, tid, uid, replacement.RecoveryCodes[0]); err != nil || !ok {
		t.Fatal("failed revoke left partial state")
	}
	if err := manager.Disable(ctx, tid, uid); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.ConsumeRecoveryCode(ctx, tid, uid, replacement.RecoveryCodes[1]); err != nil || ok {
		t.Fatal("revoked recovery code accepted")
	}
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if !user.MFARequired || user.MFAEnabled {
		t.Fatal("removing factor lowered MFA requirement or retained availability")
	}
}
