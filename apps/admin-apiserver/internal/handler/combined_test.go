package handler_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
)

type namedHandler string

func (h namedHandler) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("X-Handler", string(h))
	w.WriteHeader(http.StatusOK)
}

func TestCombinedRouterDispatchesSelfServiceExactly(t *testing.T) {
	router := handler.NewCombinedRouter(namedHandler("admin"), namedHandler("scim")).
		WithAppSelfService(namedHandler("app-self"))

	for _, tc := range []struct{ path, want string }{
		{"/api/v1/apps/app1/permission-points", "app-self"},
		{"/api/v1/apps/app1", "admin"},
		{"/api/v1/apps", "admin"},
		{"/api/v1/apps/app1/permission-points/extra", "admin"},
		{"/api/v1/apps/app1/other/permission-points", "admin"},
		{"/api/v1/apps//permission-points", "admin"},
		{"/scim/v2/Users", "scim"},
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPut, tc.path, nil))
		if got := w.Header().Get("X-Handler"); got != tc.want {
			t.Fatalf("%s dispatched to %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestCombinedRouterDispatchesDomainVerificationExactly(t *testing.T) {
	router := handler.NewCombinedRouter(namedHandler("admin"), namedHandler("scim")).
		WithAppSelfService(namedHandler("app-self")).
		WithAppDomainSelfService(namedHandler("app-domain"))

	for _, tc := range []struct{ path, want string }{
		{"/api/v1/apps/app1/domains/api.example.com/verify", "app-domain"},
		{"/api/v1/apps/app1/domains/api.example.com/verify-status", "app-domain"},
		{"/api/v1/apps/app1/domains/api.example.com", "admin"},
		{"/api/v1/apps/app1/domains/api.example.com/verify/extra", "admin"},
		{"/api/v1/apps/app1/permission-points", "app-self"},
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, tc.path, nil))
		if got := w.Header().Get("X-Handler"); got != tc.want {
			t.Fatalf("%s dispatched to %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestCombinedRouterFailsClosedWithoutDomainSelfService(t *testing.T) {
	router := handler.NewCombinedRouter(namedHandler("admin"), nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodPost,
		"/api/v1/apps/app1/domains/api.example.com/verify", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (must not fall back to admin auth)", w.Code)
	}
}

func TestCombinedRouterFailsClosedWithoutSelfService(t *testing.T) {
	router := handler.NewCombinedRouter(namedHandler("admin"), nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/api/v1/apps/app1/permission-points", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (must not fall back to admin auth)", w.Code)
	}
}
