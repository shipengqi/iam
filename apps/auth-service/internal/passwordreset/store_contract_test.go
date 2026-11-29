package passwordreset

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
)

// TestPasswordResetStoreFourStateMapping 测 adapter 的领域映射：
// NotFound → ErrInvalidToken；Consumed → userID；Conflict/Unavailable → 503。
func TestPasswordResetStoreFourStateMapping(t *testing.T) {
	ctx := context.Background()
	store := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))

	if _, err := store.Take(ctx, "t1", "missing-hash"); err != ErrInvalidToken {
		t.Fatalf("missing token = %v, want ErrInvalidToken", err)
	}

	if err := store.Save(ctx, "t1", "hash-1", "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Take(ctx, "t1", "hash-1"); err != nil || got != "u1" {
		t.Fatalf("take = %q/%v, want u1,nil", got, err)
	}
	if _, err := store.Take(ctx, "t1", "hash-1"); err != ErrInvalidToken {
		t.Fatalf("replayed token = %v, want ErrInvalidToken", err)
	}
}

func TestPasswordResetStoreSystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]*RedisStore{
		"conflict":    NewStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)),
		"unavailable": NewStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)),
	}
	for name, store := range stores {
		_, err := store.Take(ctx, "t1", "hash-1")
		contracttest.AssertStateUnavailable(t, err)
		if errors.Is(err, ErrInvalidToken) {
			t.Fatalf("%s must not degrade to ErrInvalidToken", name)
		}
	}
}
