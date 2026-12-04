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

// captchaAdmission 返回一个已准入、CaptchaMode 为给定值的桩。
// 租户验证码模式的唯一来源是已准入配置，不存在并行的配置读取 port。
// 返回具体类型以便用例断言 Admit 的调用次数（?mode= 不得跳过准入）。
func captchaAdmission(mode string) *tenantadmission.StubAdmission {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaMode = mode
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

func (s *countingCaptchaStore) Save(ctx context.Context, id, answer string, ttl time.Duration) error {
	s.saves++
	return s.inner.Save(ctx, id, answer, ttl)
}

func (s *countingCaptchaStore) Verify(ctx context.Context, id, answer string) (bool, error) {
	return s.inner.Verify(ctx, id, answer)
}

func (s *countingCaptchaStore) VerifyWithValue(ctx context.Context, id string) (string, error) {
	return s.inner.VerifyWithValue(ctx, id)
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

// TestCaptchaQueryModeCannotDowngrade 取代旧的 TestCaptchaModeOverride：
// ?mode= 不再有覆盖语义——mode 只从已准入配置读取，客户端不能先领 image
// 挑战再以 captcha_mode=image 提交。?mode= 出现时仍必须经过准入。
func TestCaptchaQueryModeCannotDowngrade(t *testing.T) {
	adm := captchaAdmission("behavior") // 租户默认 behavior
	r := handler.NewCaptchaRouter(captcha.NewGate(captcha.NewMemoryStore()), adm, ratelimit.NewNoop())
	w := captchaReq(t, r, "GET", "/api/v1/captcha?mode=image", "")
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	data := env.Data.(map[string]any)
	if data["mode"] != "behavior" {
		t.Fatalf("query param must not override tenant config: %v", data)
	}
	if adm.CallCount() < 1 {
		t.Fatalf("?mode= must still pass admission, calls = %d", adm.CallCount())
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

func TestCaptchaVerifyEndpointRejectsBodyModeDowngrade(t *testing.T) {
	store := captcha.NewMemoryStore()
	r := handler.NewCaptchaRouter(captcha.NewGate(store), captchaAdmission("behavior"), ratelimit.NewNoop())
	// 先领取 behavior 挑战。
	w := captchaReq(t, r, "GET", "/api/v1/captcha", "")
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	id := env.Data.(map[string]any)["id"].(string)

	// 请求体谎称 image 并提交文本答案，必须按 behavior 规则拒绝。
	w = captchaReq(t, r, "POST", "/api/v1/captcha/verify",
		`{"id":"`+id+`","mode":"image","text":"WRONG"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("downgrade status = %d, body = %s", w.Code, w.Body.String())
	}
}

// TestCaptchaGenerateFailsClosedOnAdmissionUnavailable 守护只读端点的 fail-closed：
// 准入失败必须 503、不签发挑战、不写验证码后端，且任何 ?mode= 都不是绕过通道。
// 三行分别覆盖「无 mode」「?mode=image」「?mode=behavior」——生产前端恒带 ?mode=，
// 只测无 mode 的分支会把绕过路径留成死代码。
func TestCaptchaGenerateFailsClosedOnAdmissionUnavailable(t *testing.T) {
	for _, path := range []string{
		"/api/v1/captcha",
		"/api/v1/captcha?mode=image",
		"/api/v1/captcha?mode=behavior",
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
			if strings.Contains(w.Body.String(), "challenge") || strings.Contains(w.Body.String(), "data:image") {
				t.Fatalf("denied captcha must not issue a challenge: %s", w.Body.String())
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

// TestCaptchaGenerateDeniedByCrossRegion ?mode= 同样不能绕过跨区 403。
func TestCaptchaGenerateDeniedByCrossRegion(t *testing.T) {
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.RegionDenial())
	store := &countingCaptchaStore{inner: captcha.NewMemoryStore()}
	r := handler.NewCaptchaRouter(captcha.NewGate(store), stub, ratelimit.NewNoop())

	w := captchaReq(t, r, "GET", "/api/v1/captcha?mode=behavior", "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
	if store.saves != 0 {
		t.Fatalf("denied captcha wrote %d challenges to the store, want 0", store.saves)
	}
}

// TestCaptchaAdmissionIsRequired 说明准入是构造必需依赖：nil 属装配错误，启动期 panic。
func TestCaptchaAdmissionIsRequired(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil admission must panic at wiring time")
		}
	}()
	_ = handler.NewCaptchaRouter(captcha.NewGate(captcha.NewMemoryStore()), nil, ratelimit.NewNoop())
}

// TestCaptchaLimiterIsRequired 说明限流是构造必需依赖：贵的挑战签发不能无限流。
func TestCaptchaLimiterIsRequired(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil limiter must panic at wiring time")
		}
	}()
	_ = handler.NewCaptchaRouter(captcha.NewGate(captcha.NewMemoryStore()), captchaAdmission("image"), nil)
}

// TestCaptchaEndpointHasLimiter 无需 Redis 即可证明限流中间件挂在签发端点上：
// 用未配置 Redis 的真实 limiter（非 no-op），请求必须在准入之后被 fail-closed
// 成 503，而不是签发挑战。若中间件未注册，这里会是 200。
func TestCaptchaEndpointHasLimiter(t *testing.T) {
	limiter := ratelimit.New(nil, map[string]ratelimit.Policy{
		"captcha": {Limit: 1, Window: time.Minute},
	})
	store := &countingCaptchaStore{inner: captcha.NewMemoryStore()}
	r := handler.NewCaptchaRouter(captcha.NewGate(store), captchaAdmission("image"), limiter)

	w := captchaReq(t, r, "GET", "/api/v1/captcha", "")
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
