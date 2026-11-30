package mfa_test

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/pquerna/otp/totp"
	"testing"
	"time"
)

type failingDelete struct {
	*mfa.RedisSecretStore
	err error
}

func (s *failingDelete) Delete(context.Context, string, string) error { return s.err }

func TestDisableRevokesSecretAndRecoveryBatch(t *testing.T) {
	ctx := context.Background()
	store := mfa.NewMemorySecretStore()
	manager := mfa.NewManager("IAM", store)
	enrollment, err := manager.Enroll(ctx, "t", "u", "alice")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(enrollment.Secret, time.Now())
	if err := manager.Confirm(ctx, "t", "u", code); err != nil {
		t.Fatal(err)
	}
	if err := manager.Disable(ctx, "t", "u"); err != nil {
		t.Fatal(err)
	}
	if err := manager.Verify(ctx, "t", "u", enrollment.RecoveryCodes[0]); !errors.Is(err, mfa.ErrNotEnrolled) {
		t.Fatalf("revoked recovery: %v", err)
	}
}

func TestDisableFailurePreservesAuthenticator(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("write failed")
	store := &failingDelete{RedisSecretStore: mfa.NewMemorySecretStore(), err: boom}
	manager := mfa.NewManager("IAM", store)
	enrollment, err := manager.Enroll(ctx, "t", "u", "alice")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(enrollment.Secret, time.Now())
	if err := manager.Confirm(ctx, "t", "u", code); err != nil {
		t.Fatal(err)
	}
	if err := manager.Disable(ctx, "t", "u"); !errors.Is(err, boom) {
		t.Fatalf("disable: %v", err)
	}
	if err := manager.Verify(ctx, "t", "u", enrollment.RecoveryCodes[0]); err != nil {
		t.Fatalf("failed revoke changed state: %v", err)
	}
}
