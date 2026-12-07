package accountrecovery

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
	"github.com/redis/go-redis/v9"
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

func TestRedisRecoveryInspectionPreservesSingleUseAndLatestAuthority(t *testing.T) {
	addr := os.Getenv("B1_REDIS_ADDR")
	if addr == "" {
		t.Skip("B1_REDIS_ADDR is required for Redis inspection verification")
	}
	client := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = client.Close() })
	store := NewRedisStore(client)
	ctx := context.Background()
	userID := newID("recovery-test")
	const tenant = "recovery-inspection"
	oldHash, newHash := HashToken("old-"+userID), HashToken("new-"+userID)
	if err := store.Issue(ctx, tenant, PurposePasswordReset, oldHash, userID, time.Minute); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if user, err := store.Inspect(ctx, tenant, PurposePasswordReset, oldHash); err != nil || user != userID {
			t.Fatalf("inspection consumed valid authority: %s/%v", user, err)
		}
	}
	if _, err := store.Inspect(ctx, tenant, PurposeEmailVerify, oldHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("purpose isolation failed: %v", err)
	}
	if err := store.Issue(ctx, tenant, PurposePasswordReset, newHash, userID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Inspect(ctx, tenant, PurposePasswordReset, oldHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("superseded authority accepted: %v", err)
	}
	if user, err := store.Inspect(ctx, tenant, PurposePasswordReset, newHash); err != nil || user != userID {
		t.Fatalf("latest authority unavailable: %s/%v", user, err)
	}
	if _, err := store.Take(ctx, tenant, PurposePasswordReset, newHash); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Inspect(ctx, tenant, PurposePasswordReset, newHash); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("consumed authority inspected: %v", err)
	}
}
