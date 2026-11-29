package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
)

func TestOIDCCodeStoreCredentialContract(t *testing.T) {
	shared := onetime.NewMemoryBackend()
	onetime.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(shared, onetime.DefaultMaxAttempts)
	}, onetime.WithCrossInstanceFactory(func(t *testing.T) (onetime.Credential, onetime.Credential) {
		return onetime.New(shared, onetime.DefaultMaxAttempts), onetime.New(shared, onetime.DefaultMaxAttempts)
	}))
}

func TestOIDCRefreshStoreCredentialContract(t *testing.T) {
	onetime.RunCredentialContract(t, func(t *testing.T) onetime.Credential {
		return onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)
	})
}

func TestOIDCStoresAreSingleUseThinAdapters(t *testing.T) {
	ctx := context.Background()
	codes := NewCodeStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	req := AuthRequest{ClientID: "app1", RedirectURI: "https://app/cb", TenantID: "t1"}
	if err := codes.Save(ctx, "code1", req, "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, _, err := codes.Consume(ctx, "code1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := codes.Consume(ctx, "code1"); err != ErrCodeNotFound {
		t.Fatalf("replayed code = %v, want ErrCodeNotFound", err)
	}

	refresh := NewMemoryRefreshStore()
	if err := refresh.Save(ctx, "tok1", "u1", "t1", "app1", "s1", 0, time.Now().Unix(), time.Hour); err != nil {
		t.Fatal(err)
	}
	newToken, _, _, _, _, _, err := refresh.Rotate(ctx, "tok1")
	if err != nil || newToken == "" {
		t.Fatalf("first rotate = %q, %v", newToken, err)
	}
	if _, _, _, _, _, _, err := refresh.Rotate(ctx, "tok1"); err == nil {
		t.Fatal("replayed refresh token must fail")
	}
}
