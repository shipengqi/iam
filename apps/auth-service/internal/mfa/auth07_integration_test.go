package mfa

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

// TestB1TOTPReenrollmentKeepsActiveUntilConfirmed 是 AUTH-07 的回归：
// 自助重绑只新增 pending，旧 active TOTP/恢复码在确认前保持可用；
// 确认成功后旧凭据才被撤销，凭据代际只递增一次；放弃重绑不破坏旧凭据。
func TestB1TOTPReenrollmentKeepsActiveUntilConfirmed(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store, err := NewGormSecretStore(db.New(gdb), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1800000000, 0)
	store.now = func() time.Time { return now }
	manager := NewManager("IAM", store)

	first, err := manager.Enroll(ctx, tid, uid, "alice")
	if err != nil {
		t.Fatal(err)
	}
	confirmTOTPAt(t, manager, ctx, tid, uid, first.Secret, now)
	assertCredentialVersion(t, gdb, uid, 2)
	assertTOTPState(t, gdb, tid, uid, 1, 0)

	// 重绑：旧 active 与恢复码不能被提前撤销，凭据代际也不能在确认前变化。
	second, err := manager.Enroll(ctx, tid, uid, "alice")
	if err != nil {
		t.Fatal(err)
	}
	assertCredentialVersion(t, gdb, uid, 2)
	assertTOTPState(t, gdb, tid, uid, 1, 1)
	if active, err := store.Get(ctx, tid, uid); err != nil || active != first.Secret {
		t.Fatalf("active secret during re-enrollment = %q/%v, want old secret", active, err)
	}

	now = now.Add(30 * time.Second)
	if err := manager.Verify(ctx, tid, uid, mustTOTP(t, first.Secret, now)); err != nil {
		t.Fatalf("old TOTP stopped working during pending enrollment: %v", err)
	}
	if err := manager.Verify(ctx, tid, uid, first.RecoveryCodes[0]); err != nil {
		t.Fatalf("old recovery code stopped working during pending enrollment: %v", err)
	}

	// 确认新认证器：旧 active 在同一事务内撤销，代际只递增一次。
	now = now.Add(30 * time.Second)
	confirmTOTPAt(t, manager, ctx, tid, uid, second.Secret, now)
	assertCredentialVersion(t, gdb, uid, 3)
	assertTOTPState(t, gdb, tid, uid, 1, 0)
	if active, err := store.Get(ctx, tid, uid); err != nil || active != second.Secret {
		t.Fatalf("active secret after confirmation = %q/%v, want new secret", active, err)
	}

	now = now.Add(30 * time.Second)
	if err := manager.Verify(ctx, tid, uid, mustTOTP(t, first.Secret, now)); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("old TOTP survived confirmation: %v", err)
	}
	if err := manager.Verify(ctx, tid, uid, first.RecoveryCodes[1]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("old recovery code survived confirmation: %v", err)
	}
	if err := manager.Verify(ctx, tid, uid, second.RecoveryCodes[0]); err != nil {
		t.Fatalf("new recovery code rejected after confirmation: %v", err)
	}

	// 放弃第二次重绑：当前 active 继续可用，代际不变。
	now = now.Add(30 * time.Second)
	if _, err := manager.Enroll(ctx, tid, uid, "alice"); err != nil {
		t.Fatal(err)
	}
	assertCredentialVersion(t, gdb, uid, 3)
	assertTOTPState(t, gdb, tid, uid, 1, 1)
	if active, err := store.Get(ctx, tid, uid); err != nil || active != second.Secret {
		t.Fatalf("abandoned enrollment changed active secret: %q/%v", active, err)
	}
	if err := manager.Verify(ctx, tid, uid, mustTOTP(t, second.Secret, now)); err != nil {
		t.Fatalf("active TOTP broken by abandoned enrollment: %v", err)
	}

	// 再次重绑必须替换未完成的 pending，不能堆积多条待确认认证器。
	now = now.Add(30 * time.Second)
	fourth, err := manager.Enroll(ctx, tid, uid, "alice")
	if err != nil {
		t.Fatal(err)
	}
	assertCredentialVersion(t, gdb, uid, 3)
	assertTOTPState(t, gdb, tid, uid, 1, 1)
	var pending domain.Authenticator
	if err := gdb.Where("tenant_id = ? AND user_id = ? AND kind = 'totp' AND status = 'pending' AND revoked_at IS NULL", tid, uid).
		First(&pending).Error; err != nil {
		t.Fatal(err)
	}
	if pendingSecret, err := store.decrypt(pending); err != nil || pendingSecret != fourth.Secret {
		t.Fatalf("pending secret = %q/%v, want latest enrollment", pendingSecret, err)
	}
	if active, err := store.Get(ctx, tid, uid); err != nil || active != second.Secret {
		t.Fatalf("replacing pending changed active secret: %q/%v", active, err)
	}
	if err := manager.Verify(ctx, tid, uid, mustTOTP(t, second.Secret, now)); err != nil {
		t.Fatalf("active TOTP broken by replacing pending: %v", err)
	}
}

func confirmTOTPAt(t *testing.T, manager *Manager, ctx context.Context, tid, uid, secret string, at time.Time) {
	t.Helper()
	if err := manager.Confirm(ctx, tid, uid, mustTOTP(t, secret, at)); err != nil {
		t.Fatalf("confirm TOTP: %v", err)
	}
}

func mustTOTP(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func assertCredentialVersion(t *testing.T, gdb *gorm.DB, uid string, want int64) {
	t.Helper()
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.CredentialVersion != want {
		t.Fatalf("credential_version = %d, want %d", user.CredentialVersion, want)
	}
}

func assertTOTPState(t *testing.T, gdb *gorm.DB, tid, uid string, active, pending int64) {
	t.Helper()
	var gotActive, gotPending int64
	if err := gdb.Model(&domain.Authenticator{}).
		Where("tenant_id = ? AND user_id = ? AND kind = 'totp' AND status = 'active' AND revoked_at IS NULL", tid, uid).
		Count(&gotActive).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&domain.Authenticator{}).
		Where("tenant_id = ? AND user_id = ? AND kind = 'totp' AND status = 'pending' AND revoked_at IS NULL", tid, uid).
		Count(&gotPending).Error; err != nil {
		t.Fatal(err)
	}
	if gotActive != active || gotPending != pending {
		t.Fatalf("TOTP state = active:%d pending:%d, want active:%d pending:%d", gotActive, gotPending, active, pending)
	}
}
