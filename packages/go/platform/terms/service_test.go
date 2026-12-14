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

// CORE-17 回归：同一 kind 发布 v2 后，v1 仍在库里，但不能再出现在生效集合中。
func TestActiveVersionsKeepsOnlyLatestPerKind(t *testing.T) {
	now := time.Now().UTC()
	base := now.Add(-72 * time.Hour)
	termsV1 := domain.TermsVersion{ID: "tv_terms_1", Kind: domain.TermsKindTerms, Version: "1.0",
		EffectiveAt: base, CreatedAt: base}
	termsV2 := domain.TermsVersion{ID: "tv_terms_2", Kind: domain.TermsKindTerms, Version: "2.0",
		EffectiveAt: base.Add(24 * time.Hour), CreatedAt: base.Add(24 * time.Hour)}
	privacyV1 := domain.TermsVersion{ID: "tv_privacy_1", Kind: domain.TermsKindPrivacy, Version: "1.0",
		EffectiveAt: base, CreatedAt: base}
	futureTerms := domain.TermsVersion{ID: "tv_terms_future", Kind: domain.TermsKindTerms, Version: "3.0",
		EffectiveAt: now.Add(time.Hour), CreatedAt: now}

	store := terms.NewMemoryStore()
	store.AddVersions("t1", termsV1, termsV2, privacyV1, futureTerms)
	svc := terms.NewWithClock(store, func() time.Time { return now })

	versions, err := svc.ActiveVersions(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(versions))
	for _, v := range versions {
		ids = append(ids, v.ID)
	}
	if len(ids) != 2 || ids[0] != privacyV1.ID || ids[1] != termsV2.ID {
		t.Fatalf("active versions = %v, want [%s %s]", ids, privacyV1.ID, termsV2.ID)
	}
}

// 未来生效的版本不能提前顶掉当前版本；它生效之前旧版本仍是强制同意对象。
func TestFutureVersionDoesNotHideCurrentVersion(t *testing.T) {
	now := time.Now().UTC()
	current := domain.TermsVersion{ID: "tv_v1", Kind: domain.TermsKindTerms, Version: "1.0",
		EffectiveAt: now.Add(-time.Hour), CreatedAt: now.Add(-time.Hour)}
	next := domain.TermsVersion{ID: "tv_v2", Kind: domain.TermsKindTerms, Version: "2.0",
		EffectiveAt: now.Add(time.Hour), CreatedAt: now}

	store := terms.NewMemoryStore()
	store.AddVersions("t1", current, next)
	svc := terms.NewWithClock(store, func() time.Time { return now })

	versions, err := svc.ActiveVersions(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 1 || versions[0].ID != current.ID {
		t.Fatalf("active versions = %+v, want only %s", versions, current.ID)
	}
	// v2 尚未生效：既不能要求用户同意，也不能被接受。
	if err := svc.ValidateAll(context.Background(), "t1", []string{current.ID}); err != nil {
		t.Fatalf("current version rejected: %v", err)
	}
	if err := svc.Accept(context.Background(), "t1", "u1", []string{next.ID}, "", ""); err == nil {
		t.Fatal("未生效版本被接受")
	}
}

// 多个版本 same effective_at 时必须选出唯一一行，规则是 created_at 更新者优先，
// 完全相同时 id 更大者优先，避免每次查询返回不同的「当前版本」。
func TestActiveVersionTieBreakIsDeterministic(t *testing.T) {
	now := time.Now().UTC()
	effective := now.Add(-time.Hour)
	older := domain.TermsVersion{ID: "tv_old", Kind: domain.TermsKindTerms, Version: "1.0",
		EffectiveAt: effective, CreatedAt: effective.Add(-2 * time.Hour)}
	first := domain.TermsVersion{ID: "tv_a", Kind: domain.TermsKindTerms, Version: "2.0",
		EffectiveAt: effective, CreatedAt: effective.Add(-time.Hour)}
	second := domain.TermsVersion{ID: "tv_b", Kind: domain.TermsKindTerms, Version: "2.1",
		EffectiveAt: effective, CreatedAt: effective.Add(-time.Hour)}

	for _, order := range [][]domain.TermsVersion{
		{older, first, second},
		{second, first, older},
	} {
		store := terms.NewMemoryStore()
		store.AddVersions("t1", order...)
		svc := terms.NewWithClock(store, func() time.Time { return now })
		versions, err := svc.ActiveVersions(context.Background(), "t1")
		if err != nil {
			t.Fatal(err)
		}
		if len(versions) != 1 || versions[0].ID != "tv_b" {
			t.Fatalf("active versions = %+v, want single tv_b", versions)
		}
	}
}

// 用户已同意旧版本、新版本发布后必须重新同意；旧版本不再被接受。
func TestSupersededVersionIsNoLongerAccepted(t *testing.T) {
	now := time.Now().UTC()
	v1 := domain.TermsVersion{ID: "tv_v1", Kind: domain.TermsKindTerms, Version: "1.0",
		EffectiveAt: now.Add(-48 * time.Hour), CreatedAt: now.Add(-48 * time.Hour)}
	v2 := domain.TermsVersion{ID: "tv_v2", Kind: domain.TermsKindTerms, Version: "2.0",
		EffectiveAt: now.Add(-time.Hour), CreatedAt: now.Add(-time.Hour)}

	store := terms.NewMemoryStore()
	store.AddVersions("t1", v1, v2)
	svc := terms.NewWithClock(store, func() time.Time { return now })
	ctx := context.Background()

	if err := store.Accept(ctx, "t1", "u1", []string{v1.ID}, "", "", now); err != nil {
		t.Fatal(err)
	}
	err := svc.RequireAccepted(ctx, "t1", "u1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden {
		t.Fatalf("expected superseded version to force re-acceptance, got %v", err)
	}
	details, _ := apiErr.Details.(map[string]any)
	if got := details["missing_version_ids"].([]string); len(got) != 1 || got[0] != v2.ID {
		t.Fatalf("missing versions = %v, want [%s]", got, v2.ID)
	}
	if err := svc.Accept(ctx, "t1", "u1", []string{v1.ID}, "", ""); err == nil {
		t.Fatal("已失效版本被接受")
	}
	if err := svc.Accept(ctx, "t1", "u1", []string{v2.ID}, "", ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.RequireAccepted(ctx, "t1", "u1"); err != nil {
		t.Fatalf("latest version accepted but still blocked: %v", err)
	}
}
