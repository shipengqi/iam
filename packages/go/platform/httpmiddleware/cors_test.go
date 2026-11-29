package httpmiddleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
)

func nextHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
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
