package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type captchaCfgReader struct{ mode string }

func (r *captchaCfgReader) GetConfig(ctx context.Context, tenantID string) (domain.TenantConfig, error) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaMode = r.mode
	return cfg, nil
}

func newCaptchaRouter(mode string) *handler.CaptchaRouter {
	return handler.NewCaptchaRouter(captcha.NewMemoryStore(), &captchaCfgReader{mode: mode})
}

func captchaReq(t *testing.T, r *handler.CaptchaRouter, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Tenant-ID", "t_1")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestCaptchaImageMode(t *testing.T) {
	r := newCaptchaRouter("image")
	w := captchaReq(t, r, "GET", "/api/v1/captcha", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data := env.Data.(map[string]any)
	if data["mode"] != "image" {
		t.Fatalf("mode = %v", data["mode"])
	}
	if data["data"] == nil || !strings.HasPrefix(data["data"].(string), "data:image") {
		t.Fatal("missing image data")
	}
}

func TestCaptchaBehaviorMode(t *testing.T) {
	r := newCaptchaRouter("behavior")
	w := captchaReq(t, r, "GET", "/api/v1/captcha", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data := env.Data.(map[string]any)
	if data["mode"] != "behavior" {
		t.Fatalf("mode = %v", data["mode"])
	}
	if data["image"] == nil || data["thumb"] == nil || data["prompt"] == nil {
		t.Fatalf("incomplete challenge: %v", data)
	}
}

func TestCaptchaModeOverride(t *testing.T) {
	r := newCaptchaRouter("image") // 租户默认 image
	w := captchaReq(t, r, "GET", "/api/v1/captcha?mode=behavior", "")
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data := env.Data.(map[string]any)
	if data["mode"] != "behavior" {
		t.Fatalf("query param should override tenant config: %v", data)
	}
}

func TestCaptchaRequiresTenant(t *testing.T) {
	r := newCaptchaRouter("image")
	req := httptest.NewRequest("GET", "/api/v1/captcha", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestCaptchaVerifyEndpoint(t *testing.T) {
	r := newCaptchaRouter("image")
	// 先生成
	w := captchaReq(t, r, "GET", "/api/v1/captcha", "")
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	id := env.Data.(map[string]any)["id"].(string)

	// 用错误答案验证（不知道正确答案，只测端点连通）
	w = captchaReq(t, r, "POST", "/api/v1/captcha/verify",
		`{"id":"`+id+`","mode":"image","text":"WRONG"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("wrong answer status = %d", w.Code)
	}
}

func TestCaptchaConfigReaderInterface(t *testing.T) {
	// 编译期确认 CaptchaRouter 接受 ConfigReader
	var _ usecase.ConfigReader = &captchaCfgReader{mode: "image"}
}
