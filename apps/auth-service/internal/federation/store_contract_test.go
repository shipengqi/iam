package federation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
)

// TestFederationStateStoreFourStateMapping 测 adapter 的领域映射：
// NotFound → ErrStateInvalid；Consumed → StateData；Conflict/Unavailable → 503。
func TestFederationStateStoreFourStateMapping(t *testing.T) {
	ctx := context.Background()
	store := NewStateStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))

	if _, err := store.Take(ctx, "t1", "absent"); err != ErrStateInvalid {
		t.Fatalf("absent state = %v, want ErrStateInvalid", err)
	}

	want := StateData{ProviderKey: "github", ReturnURL: "/home", Expires: time.Now().Add(time.Hour)}
	if err := store.Save(ctx, "t1", "state1", want, time.Minute); err != nil {
		t.Fatal(err)
	}
	got, err := store.Take(ctx, "t1", "state1")
	if err != nil || got.ProviderKey != want.ProviderKey {
		t.Fatalf("first Take = %+v, %v", got, err)
	}
	if _, err := store.Take(ctx, "t1", "state1"); err != ErrStateInvalid {
		t.Fatalf("replayed state = %v, want ErrStateInvalid", err)
	}
}

func TestFederationStateStoreSystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]*RedisStateStore{
		"conflict":    NewStateStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)),
		"unavailable": NewStateStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)),
	}
	for name, store := range stores {
		_, err := store.Take(ctx, "t1", "state1")
		contracttest.AssertStateUnavailable(t, err)
		if errors.Is(err, ErrStateInvalid) {
			t.Fatalf("%s must not degrade to ErrStateInvalid", name)
		}
	}
}
