package accountrecovery

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
)

// TestStoreFourStateMapping 测 adapter 的领域映射：
// NotFound → ErrInvalidToken；Consumed → userID；Conflict/Unavailable → 503。
func TestStoreFourStateMapping(t *testing.T) {
	ctx := context.Background()
	store := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))

	if _, err := store.Take(ctx, "t1", PurposePasswordReset, "missing-hash"); err != ErrInvalidToken {
		t.Fatalf("missing token = %v, want ErrInvalidToken", err)
	}

	if err := store.Issue(ctx, "t1", PurposePasswordReset, "hash-1", "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Take(ctx, "t1", PurposePasswordReset, "hash-1"); err != nil || got != "u1" {
		t.Fatalf("take = %q/%v, want u1,nil", got, err)
	}
	if _, err := store.Take(ctx, "t1", PurposePasswordReset, "hash-1"); err != ErrInvalidToken {
		t.Fatalf("replayed token = %v, want ErrInvalidToken", err)
	}
}

func TestStoreSystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]*RedisStore{
		"conflict":    NewStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)),
		"unavailable": NewStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)),
	}
	for name, store := range stores {
		_, err := store.Take(ctx, "t1", PurposePasswordReset, "hash-1")
		contracttest.AssertStateUnavailable(t, err)
		if errors.Is(err, ErrInvalidToken) {
			t.Fatalf("%s must not degrade to ErrInvalidToken", name)
		}
	}
}

// TestPurposeIsolation 验证重置与验证令牌互不顶替、互不消费。
func TestPurposeIsolation(t *testing.T) {
	ctx := context.Background()
	store := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	if err := store.Issue(ctx, "t1", PurposePasswordReset, "reset-hash", "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Take(ctx, "t1", PurposeEmailVerify, "reset-hash"); err != ErrInvalidToken {
		t.Fatalf("reset token must not be consumable as verify: %v", err)
	}
	if got, err := store.Take(ctx, "t1", PurposePasswordReset, "reset-hash"); err != nil || got != "u1" {
		t.Fatalf("reset token still valid in own purpose: %q/%v", got, err)
	}
}

// TestLatestTokenWins 验证同一用户同 Purpose 只保留最新令牌。
func TestLatestTokenWins(t *testing.T) {
	ctx := context.Background()
	store := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	if err := store.Issue(ctx, "t1", PurposePasswordReset, "old-hash", "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := store.Issue(ctx, "t1", PurposePasswordReset, "new-hash", "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Take(ctx, "t1", PurposePasswordReset, "old-hash"); err != ErrInvalidToken {
		t.Fatalf("old token must be revoked: %v", err)
	}
	if got, err := store.Take(ctx, "t1", PurposePasswordReset, "new-hash"); err != nil || got != "u1" {
		t.Fatalf("new token must be valid: %q/%v", got, err)
	}
}
