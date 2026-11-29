package mfa

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestMFARecoveryCodeCredentialContract(t *testing.T) {
	onetime.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	})
}

// TestRecoveryCodeConflictNeverReturnsFalseNil 是 MFA 历史 bug 的删除测试：
// WATCH 重试耗尽过去返回 (false, nil) 伪装成「码不存在」，现在只能是 503。
func TestRecoveryCodeConflictNeverReturnsFalseNil(t *testing.T) {
	ctx := context.Background()
	cred := onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)
	store := NewSecretStore(nil, cred)
	mgr := NewManager("IAM Test", store)
	enroll, err := mgr.Enroll(ctx, "t1", "u1", "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.Verify(ctx, "t1", "u1", enroll.RecoveryCodes[0])
	if err == nil || errors.Is(err, ErrInvalidCode) {
		t.Fatalf("conflict exhaustion must not look like invalid/missing code, got %v", err)
	}
	api, ok := err.(*response.APIError)
	if !ok || api.HTTPStatus != 503 || api.Code != response.CodeStateUnavailable {
		t.Fatalf("conflict exhaustion must be 503, got %T: %v", err, err)
	}
}

func TestRecoveryCodeUnavailableIs503(t *testing.T) {
	ctx := context.Background()
	cred := onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)
	store := NewSecretStore(nil, cred)
	mgr := NewManager("IAM Test", store)
	enroll, err := mgr.Enroll(ctx, "t1", "u1", "user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Verify(ctx, "t1", "u1", enroll.RecoveryCodes[0]); err == nil {
		t.Fatal("storage error must not be swallowed")
	}
	// 每码一 key + 90 天 TTL 的布局常量可被断言。
	if RecoveryCodeTTL != 90*24*time.Hour {
		t.Fatalf("recovery code ttl = %v", RecoveryCodeTTL)
	}
	if onetime.Digest(enroll.RecoveryCodes[0]) == enroll.RecoveryCodes[0] {
		t.Fatal("recovery code must be digested before entering key")
	}
}
