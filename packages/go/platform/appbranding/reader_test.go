package appbranding_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"gorm.io/gorm"
)

type failingQueryPort struct{}

func (failingQueryPort) Query(context.Context, db.QuerySpec) (*gorm.DB, error) {
	return nil, errors.New("database unavailable")
}

func TestPublishedFailsOnDBFailureAndRequiresIDs(t *testing.T) {
	reader := appbranding.NewGormReader(failingQueryPort{})
	if _, _, err := reader.Published(context.Background(), "t1", "app1"); err == nil {
		t.Fatal("DB failure must surface as error")
	}
	if _, _, err := reader.Published(context.Background(), "  ", "app1"); err == nil {
		t.Fatal("empty tenant must fail")
	}
	if _, _, err := reader.Published(context.Background(), "t1", " "); err == nil {
		t.Fatal("empty app must fail")
	}
}

func TestPublishedRejectsCrossTenantContext(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "another")
	_, _, err := appbranding.NewGormReader(failingQueryPort{}).Published(ctx, "t1", "app1")
	if !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("cross-tenant error = %v", err)
	}
}

func TestStaticReader(t *testing.T) {
	overlay := appbranding.Overlay{ProductName: "Acme"}
	got, ok, err := appbranding.StaticReader{Overlay: overlay, HasOverlay: true}.
		Published(context.Background(), "t1", "app1")
	if err != nil || !ok || got.ProductName != "Acme" {
		t.Fatalf("static reader = %+v, ok=%v, err=%v", got, ok, err)
	}
	_, ok, err = appbranding.StaticReader{}.Published(context.Background(), "t1", "app1")
	if err != nil || ok {
		t.Fatalf("empty static reader ok=%v err=%v", ok, err)
	}
}

// TestPublishedUsesOnlyPublishedOverlay 固定读取边界：草稿与未发布行不可见，
// 缺行回落；已发布 JSON 损坏则报错，不能伪装成「没有覆盖」。
func TestPublishedUsesOnlyPublishedOverlay(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	appID := "app_" + tenant
	if err := gdb.WithContext(ctx).Create(&domain.App{
		ID: appID, TenantID: tenant, ClientID: appID, Name: "fixture", Status: "active",
		RedirectURIs: "[]", GrantTypes: "[]", Scopes: "[]", ResourceAudiences: "[]",
		PostLogoutRedirectURIs: "[]", AllowedOrigins: "[]",
	}).Error; err != nil {
		t.Fatalf("create app fixture: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM app_brandings WHERE tenant_id = ?", tenant).Error
		_ = gdb.Exec("DELETE FROM apps WHERE tenant_id = ? AND id = ?", tenant, appID).Error
	})
	reader := appbranding.NewGormReader(db.New(gdb))

	if _, ok, err := reader.Published(ctx, tenant, appID); err != nil || ok {
		t.Fatalf("no row: ok=%v err=%v", ok, err)
	}

	now := time.Now().UTC()
	row := domain.AppBranding{
		ID: "brand_" + tenant, TenantID: tenant, AppID: appID, Version: 1,
		ConfigJSON: `{"productName":"Published App","surprise":1}`,
		DraftJSON:  `{"productName":"Draft Leak"}`, DraftVersion: 2,
	}
	if err := gdb.WithContext(ctx).Create(&row).Error; err != nil {
		t.Fatalf("create draft row: %v", err)
	}
	if _, ok, err := reader.Published(ctx, tenant, appID); err != nil || ok {
		t.Fatalf("draft-only row: ok=%v err=%v", ok, err)
	}

	row.ConfigJSON = `{"productName":"Published App","primaryColor":"#123456"}`
	row.PublishedAt = &now
	if err := gdb.WithContext(ctx).Save(&row).Error; err != nil {
		t.Fatalf("publish row: %v", err)
	}
	got, ok, err := reader.Published(ctx, tenant, appID)
	if err != nil || !ok || got.ProductName != "Published App" || got.PrimaryColor != "#123456" {
		t.Fatalf("published overlay = %+v, ok=%v, err=%v", got, ok, err)
	}

	row.ConfigJSON = `{"productName":"Corrupt","surprise":true}`
	if err := gdb.WithContext(ctx).Save(&row).Error; err != nil {
		t.Fatalf("corrupt row: %v", err)
	}
	if _, _, err := reader.Published(ctx, tenant, appID); err == nil || !strings.Contains(err.Error(), "published config") {
		t.Fatalf("corrupt overlay must fail: %v", err)
	}
}
