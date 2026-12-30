package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/pquerna/otp/totp"
)

func doJSONCookie(t *testing.T, h http.Handler, method, path, body, tenant, cookieID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	if cookieID != "" {
		req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookieID})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// TestMfaEnrollAndVerifyWithSession 覆盖真实 MFA 接线：SSO 会话 → 绑定 TOTP → 首码确认 →
// 重签会话（代际已变）→ 用新会话补充认证。
//
// 确认首码会递增凭据代际，旧会话随即失效，所以确认必须交付新会话；
// 这正是「补充认证产生新证据」而不是「验证成功后什么都不变」（C37）。
func TestMfaEnrollAndVerifyWithSession(t *testing.T) {
	users := newMemStore()
	addUser(users, "13800000001", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	adm := tenantadmission.NewStubAdmission()
	uc := testsupport.AuthUsecase(users, users, caps, lock, adm)

	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	manager := mfa.NewManager("IAM", mfa.NewMemoryStore())
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		Challenges: mfachallenge.NewMemoryStore(),
		SessionIss: issuer,
		MFA:        manager,
		Subject: handler.NewSubjectResolver(sessions, nil),
	})

	sess, err := sessions.Create(domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 1) 绑定：需要有效 SSO Cookie。
	w := doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/enroll", `{}`, "t_1", sess.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("enroll status=%d body=%s", w.Code, w.Body.String())
	}
	var env struct {
		Success bool           `json:"success"`
		Data    mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Data.Secret == "" || len(env.Data.RecoveryCodes) == 0 {
		t.Fatalf("invalid enrollment: %+v", env.Data)
	}

	// 2) 生成当前时间窗口的动态码并确认首码。
	code, err := totp.GenerateCode(env.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	confirm := doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/confirm", `{"code":"`+code+`"}`, "t_1", sess.ID)
	if confirm.Code != http.StatusOK {
		t.Fatalf("confirmation status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	upgraded := iamSSOCookie(t, confirm)
	if upgraded.Value == sess.ID {
		t.Fatal("confirm must deliver a new session: the old one belongs to the previous credential generation")
	}
	upgradedSess, err := sessions.Get(context.Background(), "t_1", upgraded.Value)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	if !upgradedSess.AuthContext().Has(authn.MethodTOTP) || !upgradedSess.AuthContext().Has(authn.MethodPassword) {
		t.Fatalf("session evidence = %+v, want password + otp", upgradedSess.Methods)
	}

	// 3) 用新会话补充认证：下一个时间步的动态码必须通过。
	code, _ = totp.GenerateCode(env.Data.Secret, time.Now().Add(30*time.Second))
	w = doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"`+code+`"}`, "t_1", upgraded.Value)
	if w.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", w.Code, w.Body.String())
	}
	var okEnv struct {
		Success bool                   `json:"success"`
		Data    map[string]interface{} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &okEnv)
	if !okEnv.Success || okEnv.Data["verified"] != true {
		t.Fatalf("expected verified=true, body=%s", w.Body.String())
	}
	// step-up 轮换会话：后续请求必须使用新下发的 Cookie。
	steppedUp := iamSSOCookie(t, w)

	// 4) 错误码必须被拒绝。
	w = doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"000000"}`, "t_1", steppedUp.Value)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("wrong code status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestMfaRequiresSession 无 SSO Cookie 时 MFA 端点必须拒绝。
func TestMfaRequiresSession(t *testing.T) {
	users := newMemStore()
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	uc := testsupport.AuthUsecase(users, users, caps, lock, tenantadmission.NewStubAdmission())
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA:        mfa.NewManager("IAM", mfa.NewMemoryStore()),
		Subject:    handler.NewSubjectResolver(sso.NewMemoryStore(), nil),
	})

	w := doJSON(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"123456"}`, "t_1")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestMfaEnrollRespectsAllowedFactors 覆盖自助绑定的策略门禁：
// 组织只允许 Passkey 时，TOTP enroll 必须被拒绝，用户不会绑定一个用不了的因子。
func TestMfaEnrollRespectsAllowedFactors(t *testing.T) {
	users := newMemStore()
	addUser(users, "13800000002", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	orgPolicies := orgmfapolicy.NewMemoryReader()
	orgPolicies.Set("t_1", "u1", orgmfapolicy.Policy{
		RequireMFA:     false,
		AllowedFactors: []string{domain.OrgMFAFactorWebAuthn},
	})
	uc := usecase.New(usecase.Deps{
		Reader: users, Writer: users, Captchas: captcha.NewGate(caps), Lockout: lock,
		Admission: tenantadmission.NewStubAdmission(), Challenges: mfachallenge.NewMemoryStore(),
		Factors: testsupport.PasswordTOTPFactors{}, OrgPolicies: orgPolicies,
	})
	sessions := sso.NewMemoryStore()
	manager := mfa.NewManager("IAM", mfa.NewMemoryStore())
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA:        manager,
		Subject: handler.NewSubjectResolver(sessions, nil),
	})

	sess, err := sessions.Create(domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	w := doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/enroll", `{}`, "t_1", sess.ID)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("enroll with disallowed factor status=%d body=%s", w.Code, w.Body.String())
	}
	var env struct {
		Success bool           `json:"success"`
		Data    mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Data.Secret != "" {
		t.Fatal("must not disclose a TOTP secret when TOTP is disallowed")
	}
}
