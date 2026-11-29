package passwordreset

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
)

func TestPasswordResetStoreCredentialContract(t *testing.T) {
	onetime.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	})
}

func TestPasswordResetStoreMapsNotFoundToDomainError(t *testing.T) {
	store := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	ctx := context.Background()
	if _, err := store.Take(ctx, "t1", "missing-hash"); err != ErrInvalidToken {
		t.Fatalf("missing token = %v, want ErrInvalidToken", err)
	}
}
