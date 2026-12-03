package oidc

import (
	"context"
	"testing"
	"time"
)

// Refresh rotation must not become a sliding session: the family keeps the
// original absolute expiry, and the "used" marker's TTL matches the remaining
// lifetime so a replay can still be detected for the whole validity window.
func TestRefreshRotationKeepsAbsoluteFamilyExpiry(t *testing.T) {
	store := NewMemoryRefreshStore()
	op := store.operation()
	rec := refreshRecord{
		UserID: "u1", TenantID: "t1", ClientID: "spa", FamilyID: "f1",
		Scope: "openid", Resource: UserinfoAudience,
		CredentialVersion: 1, IssuedAt: time.Now().Add(-time.Hour).Unix(),
		ExpiresAt: time.Now().Add(30 * time.Minute),
	}
	input, _, _, err := op.commitInput(context.Background(), refreshBinding{
		Token: "old", ClientID: "spa", RequestID: "req", Fingerprint: "fp",
	}, rec, func(string, RefreshFacts) (*TokenResponse, time.Time, error) {
		return &TokenResponse{}, time.Now().Add(15 * time.Minute), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !input.Next.ExpiresAt.Equal(rec.ExpiresAt) {
		t.Fatalf("next expiry = %v, want original family expiry %v", input.Next.ExpiresAt, rec.ExpiresAt)
	}
	if input.Next.IssuedAt <= rec.IssuedAt {
		t.Fatal("a rotated token needs a fresh issued_at")
	}
	if input.OldTTL <= 0 || input.OldTTL > 30*time.Minute {
		t.Fatalf("used marker TTL = %v, want the remaining family lifetime", input.OldTTL)
	}
}
