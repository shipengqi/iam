package oidc

import (
	"context"
	"errors"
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

// TestRefreshCommitRejectsSubMillisecondRemaining：PX 以毫秒为单位，
// 0 < remaining < 1ms 会被截断成 PX 0，Redis 直接报错并把临期轮换变成 503。
// 不足一毫秒与已过期在语义上无法区分，按 not-found 拒绝。
func TestRefreshCommitRejectsSubMillisecondRemaining(t *testing.T) {
	store := NewMemoryRefreshStore()
	op := store.operation()
	rec := refreshRecord{
		UserID: "u1", TenantID: "t1", ClientID: "spa", FamilyID: "f1",
		Scope: "openid", Resource: UserinfoAudience,
		CredentialVersion: 1, ExpiresAt: time.Now().Add(500 * time.Microsecond),
	}
	input, _, _, err := op.commitInput(context.Background(), refreshBinding{
		Token: "old", ClientID: "spa", RequestID: "req", Fingerprint: "fp",
	}, rec, func(string, RefreshFacts) (*TokenResponse, time.Time, error) {
		return &TokenResponse{}, time.Now().Add(time.Minute), nil
	})
	if !errors.Is(err, errRefreshTokenNotFound) {
		t.Fatalf("sub-millisecond remaining = %v, want errRefreshTokenNotFound", err)
	}
	if input.NewToken != "" {
		t.Fatalf("rejected input must be empty: %+v", input)
	}
}

// TestRefreshCommitKeepsSubsecondTTLAbovePXZero：毫秒级剩余寿命必须原样落到 PX，
// 不能因为按秒取整而过期，也不能变成 PX 0。
func TestRefreshCommitKeepsSubsecondTTLAbovePXZero(t *testing.T) {
	store := NewMemoryRefreshStore()
	op := store.operation()
	rec := refreshRecord{
		UserID: "u1", TenantID: "t1", ClientID: "spa", FamilyID: "f1",
		CredentialVersion: 1, ExpiresAt: time.Now().Add(1500 * time.Millisecond),
	}
	input, _, _, err := op.commitInput(context.Background(), refreshBinding{
		Token: "old", ClientID: "spa", RequestID: "req", Fingerprint: "fp",
	}, rec, func(string, RefreshFacts) (*TokenResponse, time.Time, error) {
		return &TokenResponse{}, time.Now().Add(time.Minute), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if input.OldTTL.Milliseconds() < 1 || input.OldTTL > 1500*time.Millisecond {
		t.Fatalf("OldTTL = %v, want a positive subsecond PX value", input.OldTTL)
	}
}
