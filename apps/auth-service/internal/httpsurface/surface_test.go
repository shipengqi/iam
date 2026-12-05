package httpsurface_test

import (
	"encoding/json"
	stdgin "github.com/gin-gonic/gin"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestSurfacePolicies 是 HTTP surface 上的一张表驱动测试：
// 租户缺失、错前缀（未注册路径）与 Cookie 策略都通过同一个 seam 验证。
func TestSurfacePolicies(t *testing.T) {
	newSurface := func(secure func(*http.Request) bool) *httpsurface.Surface {
		s := httpsurface.New(httpsurface.Deps{SecureCookie: secure})
		s.Routes(
			httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/auth/login",
				Tenant: httpsurface.TenantHeader, Handler: func(c *stdgin.Context) {
					c.Status(http.StatusNoContent)
				}},
			httpsurface.Route{Method: http.MethodGet, Path: "/t/:tenantID/oauth2/userinfo",
				Tenant: httpsurface.TenantPathParam, TenantParam: "tenantID", Handler: func(c *stdgin.Context) {
					c.Status(http.StatusNoContent)
				}},
			httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/cookie",
				Handler: func(c *stdgin.Context) {
					http.SetCookie(c.Writer, &http.Cookie{
						Name: "iam_sso", Value: "s1", Secure: s.CookieSecure(c.Request),
					})
					c.Status(http.StatusOK)
				}},
		)
		return s
	}

	cases := []struct {
		name       string
		secure     func(*http.Request) bool
		method     string
		path       string
		tenant     string
		wantStatus int
		wantCode   string
		wantSecure bool
	}{
		{name: "tenant missing", method: http.MethodGet, path: "/api/v1/auth/login",
			wantStatus: http.StatusBadRequest, wantCode: response.CodeTenantMissing},
		{name: "tenant header accepted", method: http.MethodGet, path: "/api/v1/auth/login", tenant: "t1",
			wantStatus: http.StatusNoContent},
		{name: "tenant path accepted", method: http.MethodGet, path: "/t/t1/oauth2/userinfo",
			wantStatus: http.StatusNoContent},
		{name: "tenant path conflict", method: http.MethodGet, path: "/t/t1/oauth2/userinfo", tenant: "t2",
			wantStatus: http.StatusBadRequest, wantCode: response.CodeValidation},
		{name: "unregistered path is 404", method: http.MethodGet, path: "/api/v2/auth/login", tenant: "t1",
			wantStatus: http.StatusNotFound},
		{name: "default cookie policy ignores forwarded proto", method: http.MethodGet, path: "/api/v1/cookie",
			wantStatus: http.StatusOK, wantSecure: false},
		{name: "injected cookie policy", method: http.MethodGet, path: "/api/v1/cookie",
			secure:     func(req *http.Request) bool { return req.Header.Get("X-Forwarded-Proto") == "https" },
			wantStatus: http.StatusOK, wantSecure: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSurface(tc.secure)
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.tenant != "" {
				req.Header.Set("X-Tenant-ID", tc.tenant)
			}
			if tc.secure != nil {
				req.Header.Set("X-Forwarded-Proto", "https")
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, req)
			if w.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", w.Code, tc.wantStatus, w.Body.String())
			}
			if tc.wantCode != "" {
				var env response.ErrorEnvelope
				if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
					t.Fatal(err)
				}
				if env.Error.Code != tc.wantCode {
					t.Fatalf("code = %q, want %q", env.Error.Code, tc.wantCode)
				}
			}
			if tc.path == "/api/v1/cookie" {
				cookies := w.Result().Cookies()
				if len(cookies) != 1 || cookies[0].Secure != tc.wantSecure {
					t.Fatalf("cookies = %+v, want Secure=%v", cookies, tc.wantSecure)
				}
			}
		})
	}
}

// TestClientIPTrustsOnlyConfiguredProxies 守护限流身份与审计 IP 的可信来源：
// 未配置 TRUSTED_PROXIES 时，客户端自带的 X-Forwarded-For 必须被忽略。
func TestClientIPTrustsOnlyConfiguredProxies(t *testing.T) {
	newSurface := func() *httpsurface.Surface {
		s := httpsurface.New(httpsurface.Deps{})
		s.Routes(httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/client-ip",
			Handler: func(c *stdgin.Context) { c.String(http.StatusOK, c.ClientIP()) }})
		return s
	}
	request := func() *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/client-ip", nil)
		req.RemoteAddr = "192.0.2.10:1234"
		req.Header.Set("X-Forwarded-For", "203.0.113.99")
		return req
	}

	t.Run("spoofed header ignored by default", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXIES", "")
		w := httptest.NewRecorder()
		newSurface().ServeHTTP(w, request())
		if got := w.Body.String(); got != "192.0.2.10" {
			t.Fatalf("ClientIP = %q, want direct peer 192.0.2.10", got)
		}
	})

	t.Run("configured proxy header honored", func(t *testing.T) {
		t.Setenv("TRUSTED_PROXIES", "192.0.2.10")
		w := httptest.NewRecorder()
		newSurface().ServeHTTP(w, request())
		if got := w.Body.String(); got != "203.0.113.99" {
			t.Fatalf("ClientIP = %q, want forwarded 203.0.113.99", got)
		}
	})
}
