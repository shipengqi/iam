package handler_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

type testAppBrandingRepo struct{ row domain.AppBranding }

func (f *testAppBrandingRepo) Get(_ context.Context, tenantID, appID string) (*domain.AppBranding, error) {
	row := f.row
	row.TenantID, row.AppID = tenantID, appID
	return &row, nil
}
func (f *testAppBrandingRepo) SaveDraft(_ context.Context, _, _, config string) error {
	f.row.DraftJSON = config
	f.row.DraftVersion++
	return nil
}
func (f *testAppBrandingRepo) Publish(_ context.Context, _, _, config string, expectedVersion, version int, at time.Time) error {
	if expectedVersion != f.row.Version {
		return repository.ErrVersionConflict
	}
	f.row.ConfigJSON, f.row.Version, f.row.PublishedAt = config, version, &at
	return nil
}

type testAppOwner struct{ exists bool }

func (f testAppOwner) AppExists(context.Context, string, string) (bool, error) { return f.exists, nil }

type testAppBrandingRecorder struct{}

func (testAppBrandingRecorder) Record(
	_ context.Context, _ string, _ []string, fn func(context.Context) error,
) error {
	return fn(context.Background())
}

func appBrandingRouter(exists bool) http.Handler {
	brand := tenantbranding.Default("t-test")
	svc := service.NewAppBrandingService(
		&testAppBrandingRepo{row: domain.AppBranding{Version: 1}},
		testAppOwner{exists: exists},
		tenantbranding.StaticReader{Config: brand},
		testAppBrandingRecorder{},
	)
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.AppBrandingSvc = svc
	return handler.NewRouter(deps)
}

func TestAppBrandingRoutes(t *testing.T) {
	router := appBrandingRouter(true)
	w := brandingRequest(router, http.MethodGet, "/api/v1/apps/app1/branding", "", true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"resolved"`) {
		t.Fatalf("get = %d %s", w.Code, w.Body.String())
	}

	w = brandingRequest(router, http.MethodPut, "/api/v1/apps/app1/branding",
		`{"organizationName":"Not Allowed"}`, true)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "不能覆盖") {
		t.Fatalf("invalid wire = %d %s", w.Code, w.Body.String())
	}

	w = brandingRequest(router, http.MethodPut, "/api/v1/apps/app1/branding",
		`{"productName":"Acme CRM"}`, true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"productName":"Acme CRM"`) {
		t.Fatalf("save = %d %s", w.Code, w.Body.String())
	}

	w = brandingRequest(router, http.MethodPost, "/api/v1/apps/app1/branding/publish", "", true)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"publishedAt":`) {
		t.Fatalf("publish = %d %s", w.Code, w.Body.String())
	}
}

func TestAppBrandingRouteOwnershipAndMissingDraft(t *testing.T) {
	foreign := appBrandingRouter(false)
	if w := brandingRequest(foreign, http.MethodGet, "/api/v1/apps/foreign/branding", "", true); w.Code != http.StatusNotFound {
		t.Fatalf("foreign app = %d %s", w.Code, w.Body.String())
	}
	own := appBrandingRouter(true)
	if w := brandingRequest(own, http.MethodPost, "/api/v1/apps/app1/branding/publish", "", true); w.Code != http.StatusConflict {
		t.Fatalf("publish without draft = %d %s", w.Code, w.Body.String())
	}
	if w := brandingRequest(own, http.MethodGet, "/api/v1/apps/app1/branding", "", false); w.Code != http.StatusBadRequest {
		t.Fatalf("missing tenant = %d %s", w.Code, w.Body.String())
	}
}
