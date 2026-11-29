package captcha

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
)

func TestCaptchaStoreCredentialContract(t *testing.T) {
	onetime.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	})
}

func TestVerifyDistinguishesNotFoundFromSystemError(t *testing.T) {
	ctx := context.Background()
	store := NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	if ok, err := store.Verify(ctx, "absent", "ABCD"); ok || err != nil {
		t.Fatalf("absent captcha = %v/%v, want false,nil", ok, err)
	}
	failing := NewStore(onetime.New(onetime.NewConflictBackend(0, errDown{}), onetime.DefaultMaxAttempts))
	if ok, err := failing.Verify(ctx, "id", "ABCD"); ok || err == nil {
		t.Fatalf("system failure = %v/%v, want false,503", ok, err)
	}
	if value, err := failing.VerifyWithValue(ctx, "id"); value != "" || err == nil {
		t.Fatalf("VerifyWithValue system failure = %q/%v", value, err)
	}
}

type errDown struct{}

func (errDown) Error() string { return "redis down" }
