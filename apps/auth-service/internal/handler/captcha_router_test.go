package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// captchaAdmission 返回一个已准入、按 mode 启用对应验证码种类的桩。
func captchaAdmission(mode string) *tenantadmission.StubAdmission {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = mode == "image"
	cfg.Auth.CaptchaBehaviorEnabled = mode == "behavior"
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	return adm
}

// countingCaptchaStore 包装真实 store 并统计 Save 次数：
// 准入被拒或限流时验证码后端必须完全未被触达（不消耗、不写入挑战）。
type countingCaptchaStore struct {
	inner captcha.Store
	saves int
}

func (s *countingCaptchaStore) Save(ctx context.Context, id string, scope captcha.Scope, answer string, ttl time.Duration) error {
	s.saves++
	return s.inner.Save(ctx, id, scope, answer, ttl)
}

func (s *countingCaptchaStore) Take(ctx context.Context, id string) (captcha.Scope, string, error) {
	return s.inner.Take(ctx, id)
}

func newCaptchaRouter(mode string) *handler.CaptchaRouter {
	return handler.NewCaptchaRouter(captcha.NewGate(captcha.NewMemoryStore()), captchaAdmission(mode), ratelimit.NewNoop())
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

func TestCaptchaImageKindIssued(t *testing.T) {
	r := newCaptchaRouter("image")
	w := captchaReq(t, r, "GET", "/api/v1/captcha?kind=image", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data := env.Data.(map[string]any)
	if data["kind"] != "image" {
		t.Fatalf("kind = %v", data["kind"])
	}
	if data["data"] == nil || !strings.HasPrefix(data["data"].(string), "data:image") {
		t.Fatal("missing image data")
	}
}

func TestCaptchaBehaviorKindIssued(t *testing.T) {
	r := newCaptchaRouter("behavior")
	w := captchaReq(t, r, "GET", "/api/v1/captcha?kind=behavior", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data := env.Data.(map[string]any)
	if data["kind"] != "behavior" {
		t.Fatalf("kind = %v", data["kind"])
	}
	if data["image"] == nil || data["thumb"] == nil || data["prompt"] == nil {
		t.Fatalf("incomplete challenge: %v", data)
	}
}

// kind 是必填查询参数，且未启用的种类一律拒绝；旧的 ?mode= 不再有语义。
func TestCaptchaKindParamIsRequiredAndHonored(t *testing.T) {
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/v1/captcha", http.StatusBadRequest},
		{"/api/v1/captcha?mode=image", http.StatusBadRequest},
		{"/api/v1/captcha?kind=image", http.StatusBadRequest}, // 租户只启用 behavior
	} {
		w := captchaReq(t, newCaptchaRouter("behavior"), "GET", tc.path, "")
		if w.Code != tc.want {
			t.Fatalf("%s status = %d, want %d; body = %s", tc.path, w.Code, tc.want, w.Body.String())
		}
	}
	w := captchaReq(t, newCaptchaRouter("behavior"), "GET", "/api/v1/captcha?kind=behavior", "")
	if w.Code != http.StatusOK {
		t.Fatalf("enabled kind status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestCaptchaRequiresTenant(t *testing.T) {
	r := newCaptchaRouter("image")
	req := httptest.NewRequest("GET", "/api/v1/captcha?kind=image", nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestCaptchaVerifyUsesStoredKind(t *testing.T) {
	store := captcha.NewMemoryStore()
	r := handler.NewCaptchaRouter(captcha.NewGate(store), captchaAdmission("behavior"), ratelimit.NewNoop())
	w := captchaReq(t, r, "GET", "/api/v1/captcha?kind=behavior", "")
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	id := env.Data.(map[string]any)["id"].(string)

	// 文本答案不能通过行为挑战（校验种类只看签发时的记录）。
	w = captchaReq(t, r, "POST", "/api/v1/captcha/verify", `{"id":"`+id+`","text":"WRONG"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("downgrade status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), response.CodeCaptchaInvalid) {
		t.Fatalf("want CAPTCHA_INVALID, got %s", w.Body.String())
	}
}

// 准入失败必须 503/403、不签发挑战；任何 kind 参数都不是绕过通道。
func TestCaptchaGenerateFailsClosedOnAdmissionUnavailable(t *testing.T) {
	for _, path := range []string{
		"/api/v1/captcha?kind=image",
		"/api/v1/captcha?kind=behavior",
	} {
		t.Run(path, func(t *testing.T) {
			stub := tenantadmission.NewStubAdmission()
			stub.SetErr(tenantadmission.UnavailableDenial())
			store := &countingCaptchaStore{inner: captcha.NewMemoryStore()}
			r := handler.NewCaptchaRouter(captcha.NewGate(store), stub, ratelimit.NewNoop())

			w := captchaReq(t, r, "GET", path, "")
			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
			}
			if stub.CallCount() != 1 {
				t.Fatalf("admission calls = %d, want 1", stub.CallCount())
			}
			if store.saves != 0 {
				t.Fatalf("denied captcha wrote %d challenges to the store, want 0", store.saves)
			}
		})
	}
}

func TestCaptchaGenerateDeniedByCrossRegion(t *testing.T) {
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	store := &countingCaptchaStore{inner: captcha.NewMemoryStore()}
	r := handler.NewCaptchaRouter(captcha.NewGate(store), stub, ratelimit.NewNoop())

	w := captchaReq(t, r, "GET", "/api/v1/captcha?kind=behavior", "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
	if store.saves != 0 {
		t.Fatalf("denied captcha wrote %d challenges, want 0", store.saves)
	}
}

func TestCaptchaAdmissionIsRequired(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil admission must panic at wiring time")
		}
	}()
	_ = handler.NewCaptchaRouter(captcha.NewGate(captcha.NewMemoryStore()), nil, ratelimit.NewNoop())
}

func TestCaptchaLimiterIsRequired(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil limiter must panic at wiring time")
		}
	}()
	_ = handler.NewCaptchaRouter(captcha.NewGate(captcha.NewMemoryStore()), captchaAdmission("image"), nil)
}

func TestCaptchaEndpointHasLimiter(t *testing.T) {
	limiter := ratelimit.New(nil, map[string]ratelimit.Policy{
		"captcha": {Limit: 1, Window: time.Minute},
	})
	store := &countingCaptchaStore{inner: captcha.NewMemoryStore()}
	r := handler.NewCaptchaRouter(captcha.NewGate(store), captchaAdmission("image"), limiter)

	w := captchaReq(t, r, "GET", "/api/v1/captcha?kind=image", "")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 from limiter; body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "rate limiter unavailable") {
		t.Fatalf("limiter middleware not reached: %s", w.Body.String())
	}
	if store.saves != 0 {
		t.Fatalf("limited request wrote %d challenges, want 0", store.saves)
	}
}
