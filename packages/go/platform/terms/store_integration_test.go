package terms_test

import (
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/terms"
)

// CORE-17：在真库上验证 Active 的「每 kind 只取最新生效版本」语义。
// 历史版本必须留在表里（接受记录还要引用它们），但不能进入生效集合。
func TestB1TermsActiveReturnsLatestVersionPerKind(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	t.Cleanup(func() {
		for _, table := range []string{"user_terms_acceptances", "terms_versions"} {
			if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", tenant).Error; err != nil {
				t.Errorf("cleanup %s fixture: %v", table, err)
			}
		}
	})

	now := time.Now().UTC().Truncate(time.Microsecond)
	base := now.Add(-72 * time.Hour)
	rows := []domain.TermsVersion{
		{ID: tenant + "_terms_v1", TenantID: tenant, Kind: domain.TermsKindTerms, Version: "1.0",
			Content: "terms v1", ContentHash: terms.ContentHash("terms v1"),
			EffectiveAt: base, CreatedAt: base},
		{ID: tenant + "_terms_v2", TenantID: tenant, Kind: domain.TermsKindTerms, Version: "2.0",
			Content: "terms v2", ContentHash: terms.ContentHash("terms v2"),
			EffectiveAt: base.Add(24 * time.Hour), CreatedAt: base.Add(24 * time.Hour)},
		// 与 v2 同一生效时间、更晚创建：按 created_at 决胜，它才是当前版本。
		{ID: tenant + "_terms_v2b", TenantID: tenant, Kind: domain.TermsKindTerms, Version: "2.1",
			Content: "terms v2.1", ContentHash: terms.ContentHash("terms v2.1"),
			EffectiveAt: base.Add(24 * time.Hour), CreatedAt: base.Add(25 * time.Hour)},
		{ID: tenant + "_terms_v3", TenantID: tenant, Kind: domain.TermsKindTerms, Version: "3.0",
			Content: "terms v3", ContentHash: terms.ContentHash("terms v3"),
			EffectiveAt: now.Add(24 * time.Hour), CreatedAt: now},
		{ID: tenant + "_privacy_v1", TenantID: tenant, Kind: domain.TermsKindPrivacy, Version: "1.0",
			Content: "privacy v1", ContentHash: terms.ContentHash("privacy v1"),
			EffectiveAt: base, CreatedAt: base},
	}
	if err := gdb.WithContext(ctx).Create(&rows).Error; err != nil {
		t.Fatalf("create terms fixtures: %v", err)
	}

	store := terms.NewGormStore(db.New(gdb))
	active, err := store.Active(ctx, tenant, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(active) != 2 {
		t.Fatalf("active versions = %+v, want exactly one per kind", active)
	}
	byKind := map[string]domain.TermsVersion{}
	for _, v := range active {
		if _, dup := byKind[v.Kind]; dup {
			t.Fatalf("kind %s returned more than once: %+v", v.Kind, active)
		}
		byKind[v.Kind] = v
	}
	if got := byKind[domain.TermsKindTerms].ID; got != tenant+"_terms_v2b" {
		t.Errorf("active terms version = %s, want %s", got, tenant+"_terms_v2b")
	}
	if got := byKind[domain.TermsKindPrivacy].ID; got != tenant+"_privacy_v1" {
		t.Errorf("active privacy version = %s, want %s", got, tenant+"_privacy_v1")
	}

	var total int64
	if err := gdb.Model(&domain.TermsVersion{}).Where("tenant_id = ?", tenant).Count(&total).Error; err != nil {
		t.Fatal(err)
	}
	if total != int64(len(rows)) {
		t.Fatalf("history rows = %d, want %d kept", total, len(rows))
	}
}
