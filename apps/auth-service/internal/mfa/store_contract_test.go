package mfa

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
)

// TestRecoveryCodeFourStateMapping 测 adapter 的领域映射：
// NotFound → false,nil（由 Manager 折叠为 ErrInvalidCode）；Consumed → true,nil；
// Conflict/Unavailable → 503，绝不伪装成「码不存在」。
func TestRecoveryCodeFourStateMapping(t *testing.T) {
	ctx := context.Background()
	store := NewMemorySecretStore()

	// 未绑定：恢复码自然不存在。
	if ok, err := store.ConsumeRecoveryCode(ctx, "t1", "u1", "rc-1"); ok || err != nil {
		t.Fatalf("unbound consume = %v/%v, want false,nil", ok, err)
	}

	if err := store.Save(ctx, "t1", "u1", "SECRET", []string{"rc-1", "rc-2"}); err != nil {
		t.Fatal(err)
	}
	store.confirmed[secretKey("t1", "u1")] = true
	if ok, err := store.ConsumeRecoveryCode(ctx, "t1", "u1", "rc-1"); !ok || err != nil {
		t.Fatalf("consume = %v/%v, want true,nil", ok, err)
	}
	if ok, err := store.ConsumeRecoveryCode(ctx, "t1", "u1", "rc-1"); ok || err != nil {
		t.Fatalf("replay = %v/%v, want false,nil", ok, err)
	}
	if ok, err := store.ConsumeRecoveryCode(ctx, "t1", "u1", "wrong"); ok || err != nil {
		t.Fatalf("wrong code = %v/%v, want false,nil", ok, err)
	}
}

// TestRecoveryCodeConflictNeverReturnsFalseNil 是 MFA 历史 bug 的删除测试：
// WATCH 重试耗尽过去返回 (false, nil) 伪装成「码不存在」，现在只能是 503。
func TestRecoveryCodeConflictNeverReturnsFalseNil(t *testing.T) {
	ctx := context.Background()
	for name, cred := range map[string]onetime.Credential{
		"conflict":    onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts),
		"unavailable": onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts),
	} {
		store := NewSecretStore(nil, cred)
		mgr := NewManager("IAM Test", store)
		enroll, err := mgr.Enroll(ctx, "t1", "u1", "user@example.com")
		if err != nil {
			t.Fatalf("%s enroll: %v", name, err)
		}
		store.confirmed[secretKey("t1", "u1")] = true
		err = mgr.Verify(ctx, "t1", "u1", enroll.RecoveryCodes[0])
		if err == nil || errors.Is(err, ErrInvalidCode) {
			t.Fatalf("%s: system error must not look like invalid/missing code, got %v", name, err)
		}
		contracttest.AssertStateUnavailable(t, err)
	}
}

func TestRecoveryCodeKeyLayout(t *testing.T) {
	codes := []string{"rc-plain"}
	if RecoveryCodeTTL != 90*24*time.Hour {
		t.Fatalf("recovery code ttl = %v", RecoveryCodeTTL)
	}
	if onetime.Digest(codes[0]) == codes[0] {
		t.Fatal("recovery code must be digested before entering key")
	}
}
