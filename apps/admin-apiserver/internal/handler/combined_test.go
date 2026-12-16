package handler_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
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

// TestCombinedRouterEnforcesGlobalBodyLimit 守护四个挂载面的共同请求体上限：
// 即使下游处理器自己直接读 body，也必须在上限处失败，而不是把超大请求读进内存。
func TestCombinedRouterEnforcesGlobalBodyLimit(t *testing.T) {
	readAll := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, err := io.ReadAll(req.Body); err != nil {
			if httpmiddleware.IsBodyTooLarge(err) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	router := handler.NewCombinedRouter(readAll, readAll).
		WithAppSelfService(readAll).
		WithAppDomainSelfService(readAll)

	oversized := strings.Repeat("x", httpmiddleware.MaxJSONBodyBytes+1)
	withinLimit := strings.Repeat("x", httpmiddleware.MaxJSONBodyBytes)
	for _, path := range []string{
		"/api/v1/tenants",
		"/scim/v2/Users",
		"/api/v1/apps/app1/permission-points",
		"/api/v1/apps/app1/domains/api.example.com/verify",
	} {
		for _, tc := range []struct {
			name string
			body string
			want int
		}{
			{"over limit", oversized, http.StatusRequestEntityTooLarge},
			{"at limit", withinLimit, http.StatusOK},
		} {
			t.Run(path+"/"+tc.name, func(t *testing.T) {
				w := httptest.NewRecorder()
				router.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(tc.body)))
				if w.Code != tc.want {
					t.Fatalf("status = %d, want %d", w.Code, tc.want)
				}
			})
		}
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

func TestCombinedRouterHealthEndpointsBypassAuth(t *testing.T) {
	ready := false
	router := handler.NewCombinedRouter(namedHandler("admin"), namedHandler("scim")).
		WithHealth(func() bool { return ready })
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", w.Code)
	}
	w = httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz before ready status = %d, want 503", w.Code)
	}
	ready = true
	w = httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/readyz status = %d, want 200", w.Code)
	}
}
