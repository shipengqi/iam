package tenantbranding_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"gorm.io/gorm"
)

type failingQueryPort struct{}

func (failingQueryPort) Query(context.Context, db.QuerySpec) (*gorm.DB, error) {
	return nil, errors.New("database unavailable")
}

// TestPublishedFailsOnDBFailure 是 C5 的核心不变量：DB 故障必须显式失败，
// 不能被当作「租户没有配品牌」而静默回落到默认品牌。
func TestPublishedFailsOnDBFailure(t *testing.T) {
	reader := tenantbranding.NewGormReader(failingQueryPort{})
	brand, err := reader.Published(context.Background(), "t1")
	if err == nil {
		t.Fatalf("DB failure returned brand %+v with no error", brand)
	}
	if !strings.Contains(err.Error(), "query published brand") {
		t.Fatalf("error lost its cause: %v", err)
	}
}

func TestPublishedRequiresTenantAndRejectsMismatch(t *testing.T) {
	reader := tenantbranding.NewGormReader(failingQueryPort{})
	if _, err := reader.Published(context.Background(), "  "); err == nil {
		t.Fatal("empty tenant must fail")
	}
	ctx := domain.WithTenant(context.Background(), "another-tenant")
	if _, err := reader.Published(ctx, "t1"); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("cross-tenant context error = %v", err)
	}
}

func TestStaticReaderOverridesTenant(t *testing.T) {
	reader := tenantbranding.StaticReader{Config: tenantbranding.Default("other")}
	brand, err := reader.Published(context.Background(), "t1")
	if err != nil || brand.TenantID != "t1" {
		t.Fatalf("static reader = %+v, err = %v", brand, err)
	}
}

func TestPublishedUsesPublishedColumnsOnly(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	t.Cleanup(func() {
		if err := gdb.Exec("DELETE FROM tenant_brandings WHERE tenant_id = ?", tenant).Error; err != nil {
			t.Errorf("cleanup brand fixture: %v", err)
		}
	})
	now := time.Now().UTC()
	row := domain.TenantBranding{
		ID: "brand_" + tenant, TenantID: tenant, Version: 2, PublishedAt: &now,
		ConfigJSON:   `{"productName":"Published ID","organizationName":"Published Org","primaryColor":"#123456","copyright":"© published","locale":["en-US"],"login":{"showRegister":false}}`,
		DraftJSON:    `{"productName":"Draft Leak","primaryColor":"red"}`,
		DraftVersion: 3,
	}
	if err := gdb.WithContext(ctx).Create(&row).Error; err != nil {
		t.Fatalf("create brand fixture: %v", err)
	}

	brand, err := tenantbranding.NewGormReader(db.New(gdb)).Published(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	if brand.ProductName != "Published ID" || brand.OrganizationName != "Published Org" ||
		brand.PrimaryColor != "#123456" || brand.Copyright != "© published" {
		t.Fatalf("published brand = %+v", brand)
	}
	if len(brand.Locale) != 1 || brand.Locale[0] != "en-US" {
		t.Fatalf("locale = %v", brand.Locale)
	}
	if brand.Login == nil || brand.Login.ShowRegister == nil || *brand.Login.ShowRegister {
		t.Fatalf("published login flags = %+v", brand.Login)
	}
	if strings.Contains(brand.ProductName, "Draft") {
		t.Fatal("draft brand leaked into published reader")
	}
}

func TestPublishedFallsBackWithoutPublishedRow(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	brand, err := tenantbranding.NewGormReader(db.New(gdb)).Published(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	want := mail.DefaultBrand()
	if brand.ProductName != want.ProductName || brand.PrimaryColor != want.PrimaryColor ||
		brand.TenantID != tenant {
		t.Fatalf("fallback brand = %+v", brand)
	}
}

func TestPublishedDoesNotCrossTenants(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	now := time.Now().UTC()
	row := domain.TenantBranding{
		ID: "brand_" + tenant, TenantID: tenant, Version: 1, PublishedAt: &now,
		ConfigJSON: `{"productName":"Other Tenant Brand","primaryColor":"#123456"}`,
	}
	if err := gdb.WithContext(ctx).Create(&row).Error; err != nil {
		t.Fatalf("create brand fixture: %v", err)
	}
	t.Cleanup(func() {
		if err := gdb.Exec("DELETE FROM tenant_brandings WHERE tenant_id = ?", tenant).Error; err != nil {
			t.Errorf("cleanup brand fixture: %v", err)
		}
	})

	other := "reader_test_" + tenant
	otherCtx := domain.WithTenant(context.Background(), other)
	brand, err := tenantbranding.NewGormReader(db.New(gdb)).Published(otherCtx, other)
	if err != nil {
		t.Fatal(err)
	}
	if brand.ProductName == "Other Tenant Brand" || brand.PrimaryColor == "#123456" {
		t.Fatalf("brand crossed tenant boundary: %+v", brand)
	}
	if brand.ProductName != mail.DefaultBrand().ProductName {
		t.Fatalf("expected default brand, got %+v", brand)
	}
}

func TestPublishedRejectsCorruptPublishedConfig(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	now := time.Now().UTC()
	row := domain.TenantBranding{
		ID: "brand_" + tenant, TenantID: tenant, Version: 1, PublishedAt: &now,
		ConfigJSON: `{"productName":"Published","surprise":true}`,
	}
	if err := gdb.WithContext(ctx).Create(&row).Error; err != nil {
		t.Fatalf("create brand fixture: %v", err)
	}
	t.Cleanup(func() {
		if err := gdb.Exec("DELETE FROM tenant_brandings WHERE tenant_id = ?", tenant).Error; err != nil {
			t.Errorf("cleanup brand fixture: %v", err)
		}
	})
	if _, err := tenantbranding.NewGormReader(db.New(gdb)).Published(ctx, tenant); err == nil {
		t.Fatal("corrupt published config must fail instead of silently returning a default")
	}
}
