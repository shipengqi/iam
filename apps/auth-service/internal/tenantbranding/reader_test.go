package tenantbranding_test

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantbranding"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
)

func TestGormReaderUsesPublishedBrandOnly(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	t.Cleanup(func() {
		if err := gdb.Exec("DELETE FROM tenant_brandings WHERE tenant_id = ?", tenant).Error; err != nil {
			t.Errorf("cleanup brand fixture: %v", err)
		}
	})
	now := time.Now().UTC()
	row := domain.TenantBranding{
		ID:           "brand_" + tenant,
		TenantID:     tenant,
		Version:      2,
		PublishedAt:  &now,
		ConfigJSON:   `{"productName":"Published ID","organizationName":"Published Org","primaryColor":"#123456","copyright":"© published","locale":["en-US"]}`,
		DraftJSON:    `{"productName":"Draft Leak","primaryColor":"red"}`,
		DraftVersion: 3,
	}
	if err := gdb.WithContext(ctx).Create(&row).Error; err != nil {
		t.Fatalf("create brand fixture: %v", err)
	}

	got := tenantbranding.NewGormReader(db.New(gdb)).Get(ctx, tenant)
	if got.ProductName != "Published ID" || got.OrganizationName != "Published Org" ||
		got.PrimaryColor != "#123456" || got.Copyright != "© published" {
		t.Fatalf("published brand = %+v", got)
	}
	if len(got.Locales) != 1 || got.Locales[0] != "en-US" {
		t.Fatalf("locales = %v", got.Locales)
	}
	if strings.Contains(got.ProductName, "Draft") {
		t.Fatal("draft brand leaked into email reader")
	}
}

func TestGormReaderFallsBackWithoutPublishedBrand(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	got := tenantbranding.NewGormReader(db.New(gdb)).Get(ctx, tenant)
	if got.ProductName != "Workforce ID" || got.PrimaryColor != "#FFE3D6" {
		t.Fatalf("fallback brand = %+v", got)
	}
}
