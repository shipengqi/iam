package federation

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
)

func TestFederationStateStoreCredentialContract(t *testing.T) {
	onetime.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	})
}

func TestFederationStateStoreSingleUse(t *testing.T) {
	store := NewStateStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	ctx := context.Background()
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
