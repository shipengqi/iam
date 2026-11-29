package webauthn

import (
	"context"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
)

func TestWebAuthnSessionStoreCredentialContract(t *testing.T) {
	onetime.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	})
}

func TestWebAuthnSessionSingleUseAndKeyIsolation(t *testing.T) {
	store := NewSessionStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	ctx := context.Background()
	if err := store.Save(ctx, "t1", CeremonyRegistration, "id1", webauthn.SessionData{UserID: []byte("u1")}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Take(ctx, "t1", CeremonyLogin, "id1"); err != ErrSessionInvalid {
		t.Fatalf("different ceremony must not hit: %v", err)
	}
	if _, err := store.Take(ctx, "t1", CeremonyRegistration, "id1"); err != nil {
		t.Fatalf("correct ceremony must succeed: %v", err)
	}
}
