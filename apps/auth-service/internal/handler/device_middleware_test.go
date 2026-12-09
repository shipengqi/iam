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
// IP 只取 RemoteAddr（与限流/审计一致），伪造的 XFF 不得进入风控信号。
func TestDeviceMiddlewareInjectsBeforeHandler(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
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
