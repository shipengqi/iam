package webauthn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime/contracttest"
)

// TestWebAuthnSessionFourStateMapping 测 adapter 的领域映射：
// NotFound → ErrSessionInvalid；Consumed → SessionData；Conflict/Unavailable → 503。
func TestWebAuthnSessionFourStateMapping(t *testing.T) {
	store := NewSessionStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	ctx := context.Background()

	if _, err := store.Take(ctx, "t1", CeremonyLogin, "absent"); err != ErrSessionInvalid {
		t.Fatalf("absent session = %v, want ErrSessionInvalid", err)
	}
	if err := store.Save(ctx, "t1", CeremonyRegistration, "id1", webauthn.SessionData{UserID: []byte("u1")}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Take(ctx, "t1", CeremonyLogin, "id1"); err != ErrSessionInvalid {
		t.Fatalf("different ceremony must not hit: %v", err)
	}
	if got, err := store.Take(ctx, "t1", CeremonyRegistration, "id1"); err != nil || string(got.UserID) != "u1" {
		t.Fatalf("correct ceremony = %+v/%v", got, err)
	}
	if _, err := store.Take(ctx, "t1", CeremonyRegistration, "id1"); err != ErrSessionInvalid {
		t.Fatalf("replayed session = %v, want ErrSessionInvalid", err)
	}
}

func TestWebAuthnSessionSystemErrorsAre503(t *testing.T) {
	ctx := context.Background()
	stores := map[string]*RedisSessionStore{
		"conflict":    NewSessionStore(onetime.New(onetime.NewConflictBackend(99, nil), onetime.DefaultMaxAttempts)),
		"unavailable": NewSessionStore(onetime.New(onetime.NewConflictBackend(0, errors.New("redis down")), onetime.DefaultMaxAttempts)),
	}
	for name, store := range stores {
		_, err := store.Take(ctx, "t1", CeremonyLogin, "id1")
		contracttest.AssertStateUnavailable(t, err)
		if errors.Is(err, ErrSessionInvalid) {
			t.Fatalf("%s must not degrade to ErrSessionInvalid", name)
		}
	}
}
