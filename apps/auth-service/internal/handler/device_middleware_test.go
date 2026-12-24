package handler_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
)

// 设备事实必须在路由链最前面注入，让 completion 在 handler 之前就读到 IP/UA；
// IP 经 Gin c.ClientIP() 解析并遵守 TRUSTED_PROXIES：未配置可信代理时忽略伪造的 XFF，
// 配置了可信代理时从来自可信代理的 XFF 中提取真实客户端 IP。
func TestDeviceMiddlewareInjectsBeforeHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	if err := engine.SetTrustedProxies(nil); err != nil {
		t.Fatal(err)
	}
	engine.Use(handler.DeviceMiddleware())
	engine.GET("/probe", func(c *gin.Context) {
		d := sso.DeviceFromContext(c.Request.Context())
		c.String(http.StatusOK, d.IP+"|"+d.UserAgent)
	})

	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	req.RemoteAddr = "198.51.100.7:4321"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.Header.Set("User-Agent", "probe-agent")
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)

	if got, want := w.Body.String(), "198.51.100.7|probe-agent"; got != want {
		t.Fatalf("device = %q, want %q", got, want)
	}
}

func TestDeviceMiddlewareHonorsTrustedProxies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	if err := engine.SetTrustedProxies([]string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	engine.Use(handler.DeviceMiddleware())
	engine.GET("/probe", func(c *gin.Context) {
		d := sso.DeviceFromContext(c.Request.Context())
		c.String(http.StatusOK, d.IP+"|"+d.UserAgent)
	})

	// 来自可信代理：取 XFF 中的真实来源 IP。
	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	req.RemoteAddr = "10.0.0.5:4321"
	req.Header.Set("X-Forwarded-For", "203.0.113.42")
	req.Header.Set("User-Agent", "proxy-agent")
	w := httptest.NewRecorder()
	engine.ServeHTTP(w, req)
	if got, want := w.Body.String(), "203.0.113.42|proxy-agent"; got != want {
		t.Fatalf("trusted proxy device = %q, want %q", got, want)
	}

	// 非可信来源伪造 XFF：回落 RemoteAddr。
	spoof := httptest.NewRequest(http.MethodGet, "/probe", nil)
	spoof.RemoteAddr = "198.51.100.8:4321"
	spoof.Header.Set("X-Forwarded-For", "203.0.113.42")
	spoof.Header.Set("User-Agent", "spoof-agent")
	w2 := httptest.NewRecorder()
	engine.ServeHTTP(w2, spoof)
	if got, want := w2.Body.String(), "198.51.100.8|spoof-agent"; got != want {
		t.Fatalf("untrusted peer device = %q, want %q", got, want)
	}
}
