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
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// newSSOCaptchaRouter 装配一条真实 SSO 登录链路，并把验证码 store 暴露给测试，
// 以便模拟「用户已领取验证码」而不依赖 GET /api/v1/captcha 生成的挑战。
func newSSOCaptchaRouter() (*handler.OIDCRouter, captcha.Store) {
	adm := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = false
	cfg.Auth.CaptchaBehaviorEnabled = true
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	users := newMemStore()
	addUser(users, "13800000001", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	memoized := tenantadmission.NewRequestMemoized(adm)
	uc := testsupport.AuthUsecase(users, users, caps, lock, memoized)

	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("")
	clients := &memClients{clients: map[string]*handler.Client{
		"t_1:app1": {TenantID: "t_1", ClientID: "app1", RedirectURI: "https://app.example.com/cb"},
	}}
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, memoized, clients)
	sessions := sso.NewMemoryStore()
	r := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: km, Clients: clients, Auth: uc,
		Issuer: "https://auth.example.com", Admission: memoized,
		Sessions: sessions, SessionIss: sessionissue.NewStub(sessions),
	})
	return r, caps
}

// TestSSOLoginCaptchaAfterThreeFailures 是 P0 死锁的端到端回归：
// 默认 CaptchaAfter=3 时，3 次错误密码后第 4 次必须提交 captcha 才能登录。
// 修复前 ssoLogin 请求结构体没有 captcha_* 字段，decodeJSON 的
// DisallowUnknownFields() 会让带验证码的请求直接 400，用户永久无法登录。
func TestSSOLoginCaptchaAfterThreeFailures(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = false
	cfg.Auth.CaptchaBehaviorEnabled = true
	if cfg.Login.BehaviorCaptchaAfter != 3 {
		t.Fatalf("precondition: default behavior_captcha_after = %d, want 3", cfg.Login.BehaviorCaptchaAfter)
	}
	r, caps := newSSOCaptchaRouter()
	const phone = "13800000001"

	post := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/sso/login", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Tenant-ID", "t_1")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	// 1~3 次：错误密码，计数累加到 3（未达 MaxFailures=5，不锁定）。
	for i := 1; i <= 3; i++ {
		w := post(`{"identifier":"` + phone + `","password":"wrong"}`)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("failure %d: status = %d, body = %s", i, w.Code, w.Body.String())
		}
	}

	// 第 4 次：密码正确但缺 captcha，必须 fail-closed 返回 captcha required。
	w := post(`{"identifier":"` + phone + `","password":"Str0ng!Pass"}`)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), response.CodeCaptchaRequired) {
		t.Fatalf("4th attempt without captcha: status = %d, body = %s", w.Code, w.Body.String())
	}

	// 领取一次性行为挑战后，第 4 次带 captcha 的 SSO 登录必须成功。
	// 挑战绑定签发租户：Issue 必须用与登录请求相同的租户上下文（X-Tenant-ID）。
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	gate := captcha.NewGate(caps)
	ctx := domain.WithTenant(context.Background(), "t_1")
	ch, err := gate.Issue(ctx, adm.Admitted, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	scope, raw, err := caps.Take(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := caps.Save(ctx, ch.ID, scope, raw, captcha.DefaultTTL); err != nil {
		t.Fatal(err)
	}
	var answer struct {
		Points []struct{ X, Y int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil || len(answer.Points) == 0 {
		t.Fatalf("decode behavior answer: %v", err)
	}
	points, _ := json.Marshal(answer.Points)
	w = post(`{"identifier":"` + phone + `","password":"Str0ng!Pass",` +
		`"captcha_id":"` + ch.ID + `","captcha_points":` + string(points) + `}`)
	if w.Code != http.StatusOK {
		t.Fatalf("4th attempt with captcha: status = %d, body = %s", w.Code, w.Body.String())
	}

	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode response: %v (body = %s)", err, w.Body.String())
	}
	data, ok := env.Data.(map[string]any)
	if !ok || data["user_id"] != "u1" {
		t.Fatalf("unexpected response data: %v", env.Data)
	}
	foundCookie := false
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionissue.CookieName && c.Value != "" {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatal("successful SSO login must issue a session cookie")
	}
}
