package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

type testBrandingRepo struct{ row domain.TenantBranding }

func (f *testBrandingRepo) Get(_ context.Context, tenantID string) (*domain.TenantBranding, error) {
	row := f.row
	row.TenantID = tenantID
	return &row, nil
}
func (f *testBrandingRepo) SaveDraft(_ context.Context, tenantID, config string) error {
	f.row.TenantID, f.row.DraftJSON = tenantID, config
	f.row.DraftVersion++
	return nil
}
func (f *testBrandingRepo) Publish(_ context.Context, tenantID, config string, expectedVersion, version int, at time.Time) error {
	if expectedVersion != f.row.Version {
		return repository.ErrVersionConflict
	}
	f.row.TenantID, f.row.ConfigJSON, f.row.Version = tenantID, config, version
	f.row.PublishedAt = &at
	return nil
}

type testBrandingRecorder struct{}

func (testBrandingRecorder) Record(_ context.Context, _ string, _ []string, fn func(context.Context) error) error {
	return fn(context.Background())
}

func brandingRouter() http.Handler {
	repo := &testBrandingRepo{row: domain.TenantBranding{Version: 1}}
	svc := service.NewBrandingService(repo, testBrandingRecorder{})
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.BrandingSvc = svc
	return handler.NewRouter(deps)
}

func brandingRequest(router http.Handler, method, path, body string, withTenant bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if withTenant {
		req.Header.Set("X-Tenant-ID", "t-test")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestBrandingRoutesRequireTenantContext(t *testing.T) {
	router := brandingRouter()
	for _, path := range []string{
		"/api/v1/tenants/me/branding",
		"/api/v1/tenants/me/branding/publish",
	} {
		method := http.MethodGet
		if strings.HasSuffix(path, "publish") {
			method = http.MethodPost
		}
		if got := brandingRequest(router, method, path, `{}`, false).Code; got != http.StatusBadRequest {
			t.Fatalf("%s %s without tenant = %d", method, path, got)
		}
	}
}

func TestBrandingDraftAndPublishRoutes(t *testing.T) {
	router := brandingRouter()
	w := brandingRequest(router, http.MethodGet, "/api/v1/tenants/me/branding", "", true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Workforce ID") {
		t.Fatalf("get = %d %s", w.Code, w.Body.String())
	}

	body := `{"productName":"Acme","primaryColor":"#AABBCC","login":{"showRegister":false}}`
	w = brandingRequest(router, http.MethodPut, "/api/v1/tenants/me/branding", body, true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"draftVersion":1`) {
		t.Fatalf("save = %d %s", w.Code, w.Body.String())
	}
	var envelope struct {
		Data struct {
			Login struct {
				ShowRegister bool `json:"showRegister"`
			} `json:"login"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || envelope.Data.Login.ShowRegister {
		t.Fatalf("explicit false lost in response: %s err=%v", w.Body.String(), err)
	}

	w = brandingRequest(router, http.MethodPost, "/api/v1/tenants/me/branding/publish", "", true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"publishedAt":`) {
		t.Fatalf("publish = %d %s", w.Code, w.Body.String())
	}
}

func TestBrandingRouteRejectsInvalidWire(t *testing.T) {
	router := brandingRouter()
	w := brandingRequest(router, http.MethodPut, "/api/v1/tenants/me/branding", `{"unknown":1}`, true)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "unknown branding field") {
		t.Fatalf("invalid draft = %d %s", w.Code, w.Body.String())
	}
}
