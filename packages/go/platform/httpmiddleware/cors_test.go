package httpmiddleware_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
)

func nextHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}

// serve 用给定配置跑一次请求，返回 recorder 便于断言响应头。
func serve(t *testing.T, cfg httpmiddleware.CORSConfig, method, origin string) *httptest.ResponseRecorder {
	t.Helper()
	h := httpmiddleware.CORS(cfg)(nextHandler())
	req := httptest.NewRequest(method, "/api/v1/orgs", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// TestCORSAllowsWhitelistedOrigin 白名单来源收到 CORS 头。
func TestCORSAllowsWhitelistedOrigin(t *testing.T) {
	h := httpmiddleware.CORS(httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"https://console.example.com"},
		AllowMethods:   []string{"GET", "POST"},
		AllowHeaders:   []string{"Authorization"},
	})(nextHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Origin", "https://console.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com" {
		t.Fatalf("allow-origin = %q", w.Header().Get("Access-Control-Allow-Origin"))
	}
	if w.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatal("credentials header missing")
	}
	if w.Header().Get("Vary") != "Origin" {
		t.Fatal("Vary: Origin missing (cache poisoning risk)")
	}
}

// TestCORSRejectsUnknownOrigin 非白名单来源不写 CORS 头（浏览器拦截）。
func TestCORSRejectsUnknownOrigin(t *testing.T) {
	h := httpmiddleware.CORS(httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"https://console.example.com"},
	})(nextHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("must not allow unknown origin")
	}
	if w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatal("must not send credentials header for unknown origin")
	}
}

// TestCORSPreflight 预检 OPTIONS 直接 204，不进业务 handler。
func TestCORSPreflight(t *testing.T) {
	h := httpmiddleware.CORS(httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"https://console.example.com"},
		AllowMethods:   []string{"GET", "POST"},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("preflight must not reach handler")
	}))

	req := httptest.NewRequest(http.MethodOptions, "/api/v1/orgs", nil)
	req.Header.Set("Origin", "https://console.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d", w.Code)
	}
}

// TestCORSWildcardNeverAllowsCredentials 通配符不得回显 Origin，也不得下发凭据头。
// 回归 CORE-05：`*` 与 Allow-Credentials: true 并存会让任意站点发起带 Cookie 的跨域请求。
func TestCORSWildcardNeverAllowsCredentials(t *testing.T) {
	cfg := httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"*"},
		AllowMethods:   []string{"GET"},
		AllowHeaders:   []string{"Authorization"},
	}

	for _, origin := range []string{"https://evil.example.com", "null", "http://localhost:5173"} {
		t.Run(origin, func(t *testing.T) {
			w := serve(t, cfg, http.MethodGet, origin)
			if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
				t.Fatalf("allow-origin = %q, want *", got)
			}
			if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "" {
				t.Fatalf("allow-credentials = %q, must be absent on wildcard", got)
			}
		})
	}
}

// TestCORSWildcardPreflightOmitsCredentials 通配符预检同样不得带凭据头。
func TestCORSWildcardPreflightOmitsCredentials(t *testing.T) {
	w := serve(t, httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"*"},
		AllowMethods:   []string{"GET", "POST"},
	}, http.MethodOptions, "https://evil.example.com")

	if w.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d", w.Code)
	}
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("allow-origin = %q, want *", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("allow-credentials = %q, must be absent on wildcard preflight", got)
	}
}

// TestCORSExactMatchWinsOverWildcard 精确白名单优先于通配符：显式来源保留凭据能力。
func TestCORSExactMatchWinsOverWildcard(t *testing.T) {
	cfg := httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"*", "https://console.example.com"},
	}

	w := serve(t, cfg, http.MethodGet, "https://console.example.com")
	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example.com" {
		t.Fatalf("allow-origin = %q, want echoed origin", got)
	}
	if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("allow-credentials = %q, want true for exact match", got)
	}

	other := serve(t, cfg, http.MethodGet, "https://evil.example.com")
	if got := other.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("allow-origin = %q, want *", got)
	}
	if got := other.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("allow-credentials = %q, must be absent", got)
	}
}

// TestCORSOriginMatchIsCaseInsensitive Origin 与配置项大小写不敏感，配置项允许空白。
func TestCORSOriginMatchIsCaseInsensitive(t *testing.T) {
	w := serve(t, httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"  HTTPS://Console.Example.COM "},
	}, http.MethodGet, "https://console.example.com")

	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "https://console.example.com" {
		t.Fatalf("allow-origin = %q", got)
	}
}

// TestCORSVaryAlwaysSet 只要启用了 CORS，命中与否都必须带 Vary: Origin。
func TestCORSVaryAlwaysSet(t *testing.T) {
	cfg := httpmiddleware.CORSConfig{AllowedOrigins: []string{"https://console.example.com"}}

	cases := []struct{ name, origin string }{
		{"allowed", "https://console.example.com"},
		{"unknown", "https://evil.example.com"},
		{"no-origin", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := serve(t, cfg, http.MethodGet, tc.origin)
			if got := w.Header().Get("Vary"); got != "Origin" {
				t.Fatalf("Vary = %q, want Origin", got)
			}
		})
	}
}

// TestCORSVaryDoesNotClobberExistingValues 追加而不是覆盖既有 Vary 值。
func TestCORSVaryDoesNotClobberExistingValues(t *testing.T) {
	h := httpmiddleware.CORS(httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"https://console.example.com"},
	})(nextHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Origin", "https://console.example.com")
	w := httptest.NewRecorder()
	w.Header().Set("Vary", "Accept-Encoding")
	h.ServeHTTP(w, req)

	got := strings.Join(w.Header().Values("Vary"), ", ")
	if !strings.Contains(got, "Accept-Encoding") {
		t.Fatalf("Vary = %q, existing value lost", got)
	}
	if !strings.Contains(got, "Origin") {
		t.Fatalf("Vary = %q, Origin missing", got)
	}
}

// TestCORSVaryNotDuplicated 已有 Origin 时不重复追加。
func TestCORSVaryNotDuplicated(t *testing.T) {
	h := httpmiddleware.CORS(httpmiddleware.CORSConfig{
		AllowedOrigins: []string{"https://console.example.com"},
	})(nextHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Origin", "https://console.example.com")
	w := httptest.NewRecorder()
	w.Header().Set("Vary", "Accept-Encoding, Origin")
	h.ServeHTTP(w, req)

	values := w.Header().Values("Vary")
	count := 0
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), "Origin") {
				count++
			}
		}
	}
	if count != 1 {
		t.Fatalf("Vary = %v, Origin appears %d times", values, count)
	}
}

// TestCORSDisabledWithoutWhitelist 未配置白名单时完全透传，不写任何头（含 Vary）。
func TestCORSDisabledWithoutWhitelist(t *testing.T) {
	h := httpmiddleware.CORS(httpmiddleware.CORSConfig{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/orgs", nil)
	req.Header.Set("Origin", "https://console.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)

	if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("allow-origin = %q, want empty", got)
	}
	if got := w.Header().Get("Vary"); got != "" {
		t.Fatalf("Vary = %q, want empty when CORS disabled", got)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
}
