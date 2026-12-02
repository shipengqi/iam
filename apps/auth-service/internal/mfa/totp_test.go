package mfa_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/pquerna/otp/totp"
)

func TestEnrollAndVerifyTOTP(t *testing.T) {
	store := mfa.NewMemorySecretStore()
	mgr := mfa.NewManager("IAM Test", store)
	ctx := context.Background()

	enroll, err := mgr.Enroll(ctx, "t_1", "u1", "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if enroll.Secret == "" || !strings.HasPrefix(enroll.ProvisionURI, "otpauth://") {
		t.Fatalf("enrollment = %+v", enroll)
	}
	if len(enroll.RecoveryCodes) != 10 {
		t.Fatalf("recovery codes = %d", len(enroll.RecoveryCodes))
	}

	// 用 Secret 生成当前 TOTP 码
	code, err := totp.GenerateCode(enroll.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Verify(ctx, "t_1", "u1", code); err == nil {
		t.Fatal("pending authenticator accepted")
	}
	if err := mgr.Confirm(ctx, "t_1", "u1", code); err != nil {
		t.Fatalf("valid TOTP rejected: %v", err)
	}
	if err := mgr.Verify(ctx, "t_1", "u1", "000000"); err == nil {
		t.Fatal("invalid code should fail")
	}
}

func TestRecoveryCodeSingleUse(t *testing.T) {
	store := mfa.NewMemorySecretStore()
	mgr := mfa.NewManager("IAM Test", store)
	ctx := context.Background()

	enroll, _ := mgr.Enroll(ctx, "t_1", "u1", "user@example.com")
	rc := enroll.RecoveryCodes[0]
	code, _ := totp.GenerateCode(enroll.Secret, time.Now())
	if err := mgr.Confirm(ctx, "t_1", "u1", code); err != nil {
		t.Fatal(err)
	}

	if err := mgr.Verify(ctx, "t_1", "u1", rc); err != nil {
		t.Fatalf("recovery code rejected: %v", err)
	}
	if err := mgr.Verify(ctx, "t_1", "u1", rc); err == nil {
		t.Fatal("recovery code should be single-use")
	}
}

func TestNotEnrolled(t *testing.T) {
	mgr := mfa.NewManager("IAM Test", mfa.NewMemorySecretStore())
	if err := mgr.Verify(context.Background(), "t_1", "u1", "123456"); err != mfa.ErrNotEnrolled {
		t.Fatalf("expected ErrNotEnrolled, got %v", err)
	}
}

func TestTenantIsolation(t *testing.T) {
	store := mfa.NewMemorySecretStore()
	mgr := mfa.NewManager("IAM Test", store)
	ctx := context.Background()
	enroll, _ := mgr.Enroll(ctx, "t_1", "u1", "user@example.com")

	// 另一个租户不能验证
	if err := mgr.Verify(ctx, "t_2", "u1", enroll.RecoveryCodes[0]); err != mfa.ErrNotEnrolled {
		t.Fatalf("cross-tenant MFA should fail: %v", err)
	}
}
