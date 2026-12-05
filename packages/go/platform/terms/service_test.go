package terms_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/terms"
)

func fixture(t *testing.T) (*terms.Service, *terms.MemoryStore, domain.TermsVersion, domain.TermsVersion) {
	t.Helper()
	store := terms.NewMemoryStore()
	svc := terms.New(store)
	now := time.Now().UTC().Add(-time.Hour)
	v1 := domain.TermsVersion{ID: "tv_1", TenantID: "t1", Kind: domain.TermsKindTerms,
		Version: "1.0", Content: "terms v1", ContentHash: terms.ContentHash("terms v1"), EffectiveAt: now}
	v2 := domain.TermsVersion{ID: "tv_2", TenantID: "t1", Kind: domain.TermsKindPrivacy,
		Version: "1.0", Content: "privacy v1", ContentHash: terms.ContentHash("privacy v1"), EffectiveAt: now}
	store.AddVersions("t1", v1, v2)
	return svc, store, v1, v2
}

func TestNewVersionBlocksUntilAccepted(t *testing.T) {
	svc, _, v1, _ := fixture(t)
	ctx := context.Background()
	if err := terms.ValidateContent(v1); err != nil {
		t.Fatal(err)
	}
	err := svc.RequireAccepted(ctx, "t1", "u1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
		t.Fatalf("expected terms rejection, got %v", err)
	}
	details, _ := apiErr.Details.(map[string]any)
	if details == nil || len(details["missing_version_ids"].([]string)) != 2 {
		t.Fatalf("missing details = %+v", apiErr.Details)
	}
	if err := svc.Accept(ctx, "t1", "u1", []string{v1.ID}, "127.0.0.1", "test-ua"); err != nil {
		t.Fatal(err)
	}
	if err := svc.RequireAccepted(ctx, "t1", "u1"); err == nil {
		t.Fatal("privacy version still missing")
	}
}

func TestAcceptRejectsInactiveVersionAndIsIdempotent(t *testing.T) {
	svc, _, v1, v2 := fixture(t)
	ctx := context.Background()
	future := v2
	future.ID = "tv_future"
	future.EffectiveAt = time.Now().UTC().Add(time.Hour)
	svc, store, _, _ := fixture(t)
	store.AddVersions("t1", future)
	if err := svc.Accept(ctx, "t1", "u1", []string{"tv_future"}, "", ""); err == nil {
		t.Fatal("inactive version accepted")
	}
	if err := svc.Accept(ctx, "t1", "u1", []string{v1.ID}, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Accept(ctx, "t1", "u1", []string{v1.ID}, "", ""); err != nil {
		t.Fatal(err)
	}
	ids, err := store.Accepted(ctx, "t1", "u1")
	if err != nil || len(ids) != 1 || ids[0] != v1.ID {
		t.Fatalf("acceptances = %v, %v", ids, err)
	}
}

func TestContentHashMismatchRejected(t *testing.T) {
	_, _, v1, _ := fixture(t)
	v1.Content = "tampered"
	if err := terms.ValidateContent(v1); err == nil {
		t.Fatal("content hash mismatch accepted")
	}
}
