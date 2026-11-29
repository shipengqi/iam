package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// captchaAdmission 返回一个已准入、CaptchaMode 为给定值的桩。
// 租户验证码模式的唯一来源是已准入配置，不再有并行的配置读取 port。
func captchaAdmission(mode string) tenantadmission.TenantAdmission {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaMode = mode
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	return adm
}

func newCaptchaRouter(mode string) *handler.CaptchaRouter {
	return handler.NewCaptchaRouter(captcha.NewMemoryStore(), captchaAdmission(mode))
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

// TestCaptchaGenerateFailsClosedOnAdmissionUnavailable 守护只读端点的 fail-closed：
// 准入失败必须 503 且不签发任何挑战，旧实现会降级到 ModeImage 照常发挑战。
func TestCaptchaGenerateFailsClosedOnAdmissionUnavailable(t *testing.T) {
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	r := handler.NewCaptchaRouter(captcha.NewMemoryStore(), stub)

	w := captchaReq(t, r, "GET", "/api/v1/captcha", "")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "challenge") || strings.Contains(w.Body.String(), "data:image") {
		t.Fatalf("denied captcha must not issue a challenge: %s", w.Body.String())
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

// TestCaptchaAdmissionIsRequired 说明准入是构造必需依赖：nil 在装配期 panic。
func TestCaptchaAdmissionIsRequired(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil admission must panic at wiring time")
		}
	}()
	_ = handler.NewCaptchaRouter(captcha.NewMemoryStore(), nil)
}
