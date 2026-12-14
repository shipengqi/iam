package handler_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantresolver"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// TestCombinedRouterRouteTable 证明所有端点在一张 route table 上注册：
// 已声明的路径不会因为前缀清单漏改而静默 404；未装配的 adapter 路径仍是 404。
func TestCombinedRouterRouteTable(t *testing.T) {
	oidcRouter, _, _ := newOIDCRouter()
	surface := httpsurface.New(httpsurface.Deps{Admission: tenantadmission.NewStubAdmission()})
	wa, _, _ := newWebAuthnTestRouter(t)
	combined := handler.NewCombinedRouter(handler.CombinedRouterDeps{
		Surface: surface,
		Auth:    newTestRouter(newMemStore()),
		OIDC:    oidcRouter,
		Captcha: newCaptchaRouter("image"),
		Public: handler.NewPublicRouter(tenantadmission.NewStubAdmission(),
			brandResolverFor(tenantbranding.StaticReader{Config: tenantbranding.Default("t_1")}),
			tenantresolver.New(tenantresolver.StaticStore{})),
		WebAuthn:   wa,
		Federation: handler.NewFederationRouter(handler.FederationRouterDeps{Surface: surface, Limiter: ratelimit.NewNoop()}),
	})

	cases := []struct {
		name   string
		method string
		path   string
		tenant string
		want   int
	}{
		{name: "auth route", method: http.MethodPost, path: "/api/v1/auth/login", tenant: "t_1", want: http.StatusBadRequest},
		{name: "oidc route", method: http.MethodGet, path: "/.well-known/openid-configuration", want: http.StatusOK},
		{name: "tenant oidc route", method: http.MethodGet, path: "/t/t_1/.well-known/openid-configuration", want: http.StatusOK},
		{name: "captcha route", method: http.MethodGet, path: "/api/v1/captcha", want: http.StatusBadRequest},
		{name: "public route", method: http.MethodGet, path: "/api/v1/public/tenants/t_1/config", want: http.StatusOK},
		{name: "discovery route", method: http.MethodGet, path: "/api/v1/public/tenant-discovery?domain=corp.com", want: http.StatusNotFound},
		{name: "webauthn route", method: http.MethodPost, path: "/api/v1/webauthn/login/begin", want: http.StatusBadRequest},
		{name: "federation route", method: http.MethodGet, path: "/api/v1/federation/providers", want: http.StatusBadRequest},
		{name: "unknown path", method: http.MethodGet, path: "/api/v1/auth/not-registered", want: http.StatusNotFound},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.tenant != "" {
				req.Header.Set("X-Tenant-ID", tc.tenant)
			}
			w := httptest.NewRecorder()
			combined.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d; body = %s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

func TestCombinedRouterNilAdaptersReturn404(t *testing.T) {
	oidcRouter, _, _ := newOIDCRouter()
	combined := handler.NewCombinedRouter(handler.CombinedRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{Admission: tenantadmission.NewStubAdmission()}),
		Auth:    newTestRouter(newMemStore()),
		OIDC:    oidcRouter,
		Captcha: newCaptchaRouter("image"),
	})
	for _, path := range []string{
		"/api/v1/webauthn/credentials",
		"/api/v1/federation/providers",
		"/saml/key/metadata",
		"/api/v1/public/tenants/t_1/config",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Tenant-ID", "t_1")
		w := httptest.NewRecorder()
		combined.ServeHTTP(w, req)
		if w.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d, want 404 (adapter not mounted)", path, w.Code)
		}
	}
}
