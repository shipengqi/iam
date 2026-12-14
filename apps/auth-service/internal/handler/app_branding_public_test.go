package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/brandresolve"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

type stubResolve struct {
	gotClient string
	cfg       tenantbranding.Config
	err       error
}

func (s *stubResolve) Resolve(_ context.Context, _, clientID string) (tenantbranding.Config, error) {
	s.gotClient = clientID
	return s.cfg, s.err
}

func brandingResponse(t *testing.T, resolver brandresolve.Resolver, path string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	router := handler.NewPublicRouter(tenantadmission.NewStubAdmission(), resolver, defaultResolver())
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data, _ := env.Data.(map[string]any)
	return w, data
}

// TestPublicBrandingPassesClientIDToResolver 固定公开端点的边界：它只把 client_id
// 当查询键交给 resolver，自己既不合并也不接受 URL 中的品牌内容。
func TestPublicBrandingPassesClientIDToResolver(t *testing.T) {
	cfg := tenantbranding.Default("t1")
	cfg.ProductName = "Acme CRM"
	stub := &stubResolve{cfg: cfg}
	path := "/api/v1/public/tenants/t1/branding?client_id=%20app-1%20&productName=Injected"
	w, data := brandingResponse(t, stub, path)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if stub.gotClient != "app-1" {
		t.Fatalf("client_id = %q, want trimmed app-1", stub.gotClient)
	}
	if data["productName"] != "Acme CRM" {
		t.Fatalf("URL must not supply branding: %v", data)
	}
	for _, key := range []string{"draftVersion", "publishedAt", "overlay", "logoUrlOverride"} {
		if _, leaked := data[key]; leaked {
			t.Fatalf("public response leaked %s: %v", key, data)
		}
	}
}

func TestPublicBrandingWithoutClientIDIsByteIdentical(t *testing.T) {
	cfg := tenantbranding.Default("t1")
	stub := &stubResolve{cfg: cfg}
	_, plain := brandingResponse(t, stub, "/api/v1/public/tenants/t1/branding")
	_, withClient := brandingResponse(t, stub, "/api/v1/public/tenants/t1/branding?client_id=")
	plainJSON, _ := json.Marshal(plain)
	withClientJSON, _ := json.Marshal(withClient)
	if string(plainJSON) != string(withClientJSON) {
		t.Fatalf("empty client_id changed branding data:\n%s\n%s", plainJSON, withClientJSON)
	}
}

func TestPublicBrandingResolverFailureIsUnavailable(t *testing.T) {
	stub := &stubResolve{err: errors.New("app overlay unavailable")}
	w, data := brandingResponse(t, stub, "/api/v1/public/tenants/t1/branding?client_id=app-1")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", w.Code)
	}
	if data != nil || strings.Contains(w.Body.String(), "Workforce ID") {
		t.Fatalf("failed read must not return a brand: %s", w.Body.String())
	}
}

// TestAppBrandSourceRespectsClientStatus 覆盖生产 adapter 的归属与状态语义：
// 未知、停用、未发布都视为无覆盖，只有 active 且已发布的应用提供 overlay。
func TestAppBrandSourceRespectsClientStatus(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	activeID, inactiveID := "app_active_"+tenant, "app_inactive_"+tenant
	for _, app := range []domain.App{
		{ID: activeID, TenantID: tenant, ClientID: "client-active-" + tenant, Name: "active", Status: "active",
			RedirectURIs: "[]", GrantTypes: "[]", Scopes: "[]", ResourceAudiences: "[]", PostLogoutRedirectURIs: "[]", AllowedOrigins: "[]"},
		{ID: inactiveID, TenantID: tenant, ClientID: "client-inactive-" + tenant, Name: "inactive", Status: "inactive",
			RedirectURIs: "[]", GrantTypes: "[]", Scopes: "[]", ResourceAudiences: "[]", PostLogoutRedirectURIs: "[]", AllowedOrigins: "[]"},
	} {
		if err := gdb.WithContext(ctx).Omit("service_account_id").Create(&app).Error; err != nil {
			t.Fatalf("create app fixture: %v", err)
		}
	}
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM app_brandings WHERE tenant_id = ?", tenant).Error
		_ = gdb.Exec("DELETE FROM apps WHERE tenant_id = ?", tenant).Error
	})
	now := time.Now().UTC()
	if err := gdb.WithContext(ctx).Create(&domain.AppBranding{
		ID: "brand_" + tenant, TenantID: tenant, AppID: activeID,
		ConfigJSON: `{"productName":"Acme CRM"}`, Version: 1, PublishedAt: &now,
	}).Error; err != nil {
		t.Fatalf("create overlay fixture: %v", err)
	}
	source := handler.NewAppBrandSource(db.New(gdb))
	for _, tc := range []struct {
		client string
		ok     bool
	}{
		{"client-active-" + tenant, true},
		{"client-inactive-" + tenant, false},
		{"unknown-" + tenant, false},
		{"", false},
	} {
		overlay, ok, err := source.PublishedByClientID(ctx, tenant, tc.client)
		if err != nil || ok != tc.ok {
			t.Fatalf("client %q: ok=%v want %v err=%v", tc.client, ok, tc.ok, err)
		}
		if ok && overlay.ProductName != "Acme CRM" {
			t.Fatalf("overlay = %+v", overlay)
		}
	}
}
