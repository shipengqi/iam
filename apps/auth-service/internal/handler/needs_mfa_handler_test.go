package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/pquerna/otp/totp"
)

// failingChallengeStore 模拟挑战存储不可用；返回精确 503 APIError。
type failingChallengeStore struct{ err error }

func (s *failingChallengeStore) Issue(context.Context, string, string) (string, error) {
	return "", s.err
}

func (s *failingChallengeStore) IssueTransaction(context.Context, mfachallenge.Challenge) (mfachallenge.Issued, error) {
	return mfachallenge.Issued{}, s.err
}

func (s *failingChallengeStore) Reissue(context.Context, mfachallenge.Challenge) (mfachallenge.Issued, error) {
	return mfachallenge.Issued{}, s.err
}

func (s *failingChallengeStore) Consume(context.Context, string) (mfachallenge.Challenge, error) {
	return mfachallenge.Challenge{}, s.err
}

func (s *failingChallengeStore) Inspect(context.Context, string) (mfachallenge.Challenge, error) {
	return mfachallenge.Challenge{}, s.err
}

func (s *failingChallengeStore) MarkVerified(context.Context, string, mfachallenge.Challenge) error {
	return s.err
}

func (s *failingChallengeStore) Clear(context.Context, string) error { return s.err }

type needsMFAFixture struct {
	router     *handler.Router
	uc         *usecase.AuthUsecase
	oidc       *handler.OIDCRouter
	sessions   *sso.MemoryStore
	challenges mfachallenge.Store
	issuer     *sessionissue.Issuer
	factors    *authn.MemoryFactorReader
	adm        *tenantadmission.StubAdmission
	manager    *mfa.Manager
	users      *memStore
	secret     string
}

func newNeedsMFAFixture(t *testing.T, mfaEnabled, enroll bool) *needsMFAFixture {
	t.Helper()
	return newNeedsMFAFixtureWith(t, mfaEnabled, enroll)
}

// newNeedsMFAFixtureWith 允许注入挑战存储选项（如租户策略来源），
// 其余装配与 newNeedsMFAFixture 完全一致。
func newNeedsMFAFixtureWith(t *testing.T, mfaEnabled, enroll bool, opts ...mfachallenge.Option) *needsMFAFixture {
	t.Helper()
	users := newMemStore()
	u := addUser(users, "13800000001", "Str0ng!Pass")
	u.MFARequired = mfaEnabled
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	cfg := domain.DefaultTenantConfig()
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	challenges := mfachallenge.NewMemoryStore(opts...)
	// 因子可用性来自权威存储：生产同样注入 GormFactorReader。
	// 未绑定因子的用户必须进入受限绑定，而不是被要求一个不存在的 TOTP（C03）。
	factors := authn.NewMemoryFactorReader()
	factors.Set("t_1", "u1", authn.Factors{Password: true})
	uc := usecase.New(usecase.Deps{
		Reader: users, Writer: users, Captchas: captcha.NewGate(caps), Lockout: lock,
		Admission: adm, Challenges: challenges, Factors: factors,
		OrgPolicies: testsupport.BaselineOrgPolicy{},
	})
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	manager := mfa.NewManager("IAM", mfa.NewMemoryStore())

	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA: manager,
		Subject: handler.NewSubjectResolver(sessions, nil),
		Challenges: challenges,
		SessionIss: issuer,
	})

	// 共用同一 sessions 实例的 OIDC Router，用于验证 MFA 成功后可静默认证。
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	cl := &handler.Client{Status: "active", ClientType: "public", TokenEndpointAuthMethod: "none", RedirectURIs: []string{"https://app.example.com/cb"}, GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "profile"}, ResourceAudiences: []string{oidc.UserinfoAudience}, TenantID: "t_1", ClientID: "app1", RedirectURI: "https://app.example.com/cb", Name: "app"}
	clients := &memClients{clients: map[string]*handler.Client{"t_1:app1": cl}}
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, adm, clients)
	oidcRouter := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: km, Clients: clients, Auth: uc,
		Issuer: "https://auth.example.com", Admission: adm,
		Sessions: sessions, SessionIss: issuer,
	})

	f := &needsMFAFixture{
		router: router, uc: uc, oidc: oidcRouter, sessions: sessions,
		challenges: challenges, issuer: issuer, adm: adm, manager: manager,
		factors: factors, users: users,
	}
	if enroll {
		enrollment, err := manager.Enroll(context.Background(), "t_1", "u1", "u1")
		if err != nil {
			t.Fatal(err)
		}
		f.secret = enrollment.Secret
		factors.Set("t_1", "u1", authn.Factors{Password: true, TOTP: true})
		confirmCode, _ := totp.GenerateCode(enrollment.Secret, time.Now().Add(-30*time.Second))
		if err := manager.Confirm(context.Background(), "t_1", "u1", confirmCode); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// rebuildRouter 用替代挑战 seam 重建完整 Router。签发 seam 属于构造期依赖，
// 不再允许请求路径上事后替换。
func (f *needsMFAFixture) rebuildRouter(challenges mfachallenge.Store) {
	f.router = testsupport.AuthRouter(f.uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA:        f.manager,
		Subject: handler.NewSubjectResolver(f.sessions, nil),
		Challenges: challenges,
		SessionIss: f.issuer,
	})
}

func (f *needsMFAFixture) login(t *testing.T, tenant string) *httptest.ResponseRecorder {
	t.Helper()
	return doJSON(t, f.router, "POST", "/api/v1/auth/login",
		`{"identifier":"13800000001","password":"Str0ng!Pass"}`, tenant)
}

// needMFAtoken 断言 401 NEEDS_MFA 信封，并返回 details.mfa_token。
func needMFAtoken(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeNeedsMFA {
		t.Fatalf("code = %q, want NEEDS_MFA; body=%s", env.Error.Code, w.Body.String())
	}
	details, ok := env.Error.Details.(map[string]any)
	if !ok {
		t.Fatalf("details = %T", env.Error.Details)
	}
	token, ok := details["mfa_token"].(string)
	if !ok || token == "" {
		t.Fatalf("mfa_token = %v", details["mfa_token"])
	}
	// JSON 反序列化后数字为 float64，与源码中的 int 常量比较需同型。
	if details["expires_in"] != float64(mfachallenge.ExpiresInSeconds) {
		t.Fatalf("expires_in = %v", details["expires_in"])
	}
	return token
}

func (f *needsMFAFixture) verify(t *testing.T, tenant, token, code string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/v1/auth/mfa/verify",
		strings.NewReader(fmt.Sprintf(`{"code":%q,"mfa_token":%q}`, code, token)))
	req.Header.Set("Content-Type", "application/json")
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func (f *needsMFAFixture) verifyStepUp(t *testing.T, cookieID, code string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/v1/auth/mfa/verify",
		strings.NewReader(fmt.Sprintf(`{"code":%q}`, code)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t_1")
	if cookieID != "" {
		req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookieID})
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func iamSSOCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == "iam_sso" {
			if c.Value == "" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.MaxAge != 43200 {
				t.Fatalf("iam_sso attributes = %+v", c)
			}
			return c
		}
	}
	t.Fatal("iam_sso cookie missing")
	return nil
}

// TestNeedsMFAEndToEnd 覆盖 登录→401 NEEDS_MFA→verify→Cookie→authorize 静默认证 全链路。
func TestNeedsMFAEndToEnd(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	token := needMFAtoken(t, f.login(t, "t_1"))
	code, err := totp.GenerateCode(f.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w := f.verify(t, "t_1", token, code)
	if w.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", w.Code, w.Body.String())
	}
	var env struct {
		Success bool           `json:"success"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if !env.Success || env.Data["verified"] != true || env.Data["user_id"] != "u1" || env.Data["expires_at"] == nil {
		t.Fatalf("verify data = %v", env.Data)
	}
	cookie := iamSSOCookie(t, w)
	sess, err := f.sessions.Get(context.Background(), "t_1", cookie.Value)
	if err != nil || sess.UserID != "u1" {
		t.Fatalf("session = %+v, err = %v", sess, err)
	}

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"scope": {"openid profile"}, "code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)},
		"prompt": {"none"}, "state": {"xyz"},
	}
	authReq := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, f.oidc, "", q, "").Encode(), nil)
	authReq.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookie.Value})
	authRes := httptest.NewRecorder()
	f.oidc.ServeHTTP(authRes, authReq)
	if authRes.Code != http.StatusFound || !strings.Contains(authRes.Header().Get("Location"), "code=") {
		t.Fatalf("silent authorize status=%d location=%q body=%s",
			authRes.Code, authRes.Header().Get("Location"), authRes.Body.String())
	}
}

func TestNeedsMFAReplayRejected(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	token := needMFAtoken(t, f.login(t, "t_1"))
	code, err := totp.GenerateCode(f.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if w := f.verify(t, "t_1", token, code); w.Code != http.StatusOK {
		t.Fatalf("first verify status=%d", w.Code)
	}
	replay := f.verify(t, "t_1", token, code)
	if replay.Code != http.StatusUnauthorized {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(replay.Body.Bytes(), &env)
	if env.Error.Code != response.CodeInvalidMFAChallenge {
		t.Fatalf("replay code = %q", env.Error.Code)
	}
}

func TestNeedsMFACrossTenantRejected(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	token := needMFAtoken(t, f.login(t, "t_1"))
	cross := f.verify(t, "t_2", token, "123456")
	if cross.Code != http.StatusUnauthorized {
		t.Fatalf("cross-tenant status=%d body=%s", cross.Code, cross.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(cross.Body.Bytes(), &env)
	if env.Error.Code != response.CodeInvalidMFAChallenge {
		t.Fatalf("cross-tenant code = %q", env.Error.Code)
	}
}

func TestNeedsMFAChallengeUnavailableIs503(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	token := needMFAtoken(t, f.login(t, "t_1"))
	boom := response.NewAPIError(response.CodeStateUnavailable, "challenge store down", nil)
	f.rebuildRouter(&failingChallengeStore{err: boom})

	// 用错误验证码：若实现先调 mfa.Verify 再消费，会得到 400；503 证明顺序正确（先 Consume）。
	w := f.verify(t, "t_1", token, "000000")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("code = %q", env.Error.Code)
	}
}

// TestNeedsMFAChallengeUnavailableDoesNotLeakBackendError 注入 Error() 含 DSN/口令的
// 假错误，断言 503 响应体原始字节不泄漏，且 code 仍是 STATE_UNAVAILABLE。
func TestNeedsMFAChallengeUnavailableDoesNotLeakBackendError(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	token := needMFAtoken(t, f.login(t, "t_1"))
	boom := errors.New("onetime: backend getdel: pgx: host=10.99.0.7 password=hunter2")
	f.rebuildRouter(&failingChallengeStore{err: boom})

	w := f.verify(t, "t_1", token, "000000")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	body := w.Body.Bytes()
	for _, secret := range []string{"hunter2", "10.99.0.7", "pgx"} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatalf("response body leaked %q: %s", secret, body)
		}
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("code = %q, want %q; body=%s", env.Error.Code, response.CodeStateUnavailable, body)
	}
	details, ok := env.Error.Details.(map[string]any)
	if !ok || details["reason"] != "backend_unavailable" {
		t.Fatalf("details = %v, want stable classification", env.Error.Details)
	}
}

// TestFirstLoginRestrictedEnrollment 覆盖 C02/C41：强制 MFA 且没有任何因子时，
// 密码通过只进入受限绑定，绑定并确认首码后才取得完整凭据。
func TestFirstLoginRestrictedEnrollment(t *testing.T) {
	f := newNeedsMFAFixture(t, true, false) // 强制 MFA，未绑定任何因子
	w := f.login(t, "t_1")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	// 受限状态绝不能拿到会话 Cookie。
	for _, c := range w.Result().Cookies() {
		if c.Name == "iam_sso" && c.Value != "" {
			t.Fatal("restricted enrollment must not issue a session")
		}
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeMFAEnrollmentRequired {
		t.Fatalf("code = %q, want %q", env.Error.Code, response.CodeMFAEnrollmentRequired)
	}
	details, _ := env.Error.Details.(map[string]any)
	token, _ := details["mfa_token"].(string)
	if token == "" || details["purpose"] != "enroll" {
		t.Fatalf("details = %v", details)
	}

	// 1) 受限事务可以绑定认证器（不产生任何凭据）。
	enroll := doJSON(t, f.router, "POST", "/api/v1/auth/mfa/enroll",
		fmt.Sprintf(`{"mfa_token":%q}`, token), "t_1")
	if enroll.Code != http.StatusOK {
		t.Fatalf("enroll status=%d body=%s", enroll.Code, enroll.Body.String())
	}
	var enrollment struct {
		Data mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(enroll.Body.Bytes(), &enrollment)
	if enrollment.Data.Secret == "" {
		t.Fatalf("enrollment = %s", enroll.Body.String())
	}

	// 2) 首码确认即完成受限事务：交付会话，并记录真实的两条证据。
	code, err := totp.GenerateCode(enrollment.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	confirm := doJSON(t, f.router, "POST", "/api/v1/auth/mfa/confirm",
		fmt.Sprintf(`{"mfa_token":%q,"code":%q}`, token, code), "t_1")
	if confirm.Code != http.StatusOK {
		t.Fatalf("confirm status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	cookie := iamSSOCookie(t, confirm)
	sess, err := f.sessions.Get(context.Background(), "t_1", cookie.Value)
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	if !sess.AuthContext().Has(authn.MethodPassword) || !sess.AuthContext().Has(authn.MethodTOTP) {
		t.Fatalf("methods = %v, want password + otp", sess.Methods)
	}

	// 3) 事务已终结：同一 token 不能再确认一次。
	again := doJSON(t, f.router, "POST", "/api/v1/auth/mfa/confirm",
		fmt.Sprintf(`{"mfa_token":%q,"code":%q}`, token, code), "t_1")
	if again.Code != http.StatusUnauthorized {
		t.Fatalf("replayed confirm status=%d body=%s", again.Code, again.Body.String())
	}
}

// TestStepUpReissuesSessionWithEvidence 覆盖 C37：补充认证成功后会话必须带上新证据，
// 否则 authorize 看到的仍然只是密码保证（旧行为只返回 verified:true）。
func TestStepUpReissuesSessionWithEvidence(t *testing.T) {
	f := newNeedsMFAFixture(t, false, true)
	baseCtx := domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1)
	sess, err := f.sessions.Create(baseCtx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.sessions.Create(baseCtx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(f.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	w := f.verifyStepUp(t, sess.ID, code)
	if w.Code != http.StatusOK {
		t.Fatalf("step-up status=%d body=%s", w.Code, w.Body.String())
	}
	upgraded := iamSSOCookie(t, w)
	if upgraded.Value == sess.ID {
		t.Fatal("step-up must re-issue the session with the new evidence")
	}
	next, err := f.sessions.Get(context.Background(), "t_1", upgraded.Value)
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	if !next.AuthContext().Has(authn.MethodTOTP) {
		t.Fatalf("methods = %v, want otp recorded", next.Methods)
	}
	// 原认证时间不被补充认证改写（C36）。
	if !next.AuthTime.Equal(sess.AuthTime) {
		t.Fatalf("auth_time changed: %v -> %v", sess.AuthTime, next.AuthTime)
	}
	// R14：旧会话必须显式回收，且不能波及其它设备的会话。
	if _, err := f.sessions.Get(context.Background(), "t_1", sess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("previous session must be retired after step-up, got %v", err)
	}
	if _, err := f.sessions.Get(context.Background(), "t_1", other.ID); err != nil {
		t.Fatalf("step-up must not revoke other devices' sessions: %v", err)
	}
}

func TestMFAWithoutTokenOrSessionStillRejected(t *testing.T) {
	f := newNeedsMFAFixture(t, false, true)
	w := f.verifyStepUp(t, "", "123456")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

// restrictedEnrollToken 断言 401 MFA_ENROLLMENT_REQUIRED 信封并返回受限绑定 token。
func restrictedEnrollToken(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeMFAEnrollmentRequired {
		t.Fatalf("code = %q, want %q; body=%s", env.Error.Code, response.CodeMFAEnrollmentRequired, w.Body.String())
	}
	details, _ := env.Error.Details.(map[string]any)
	token, _ := details["mfa_token"].(string)
	if token == "" {
		t.Fatalf("mfa_token missing: %s", w.Body.String())
	}
	return token
}

// enrollWithToken 用受限事务 token 走绑定端点。
func (f *needsMFAFixture) enrollWithToken(t *testing.T, tenant, token string) *httptest.ResponseRecorder {
	t.Helper()
	return doJSON(t, f.router, "POST", "/api/v1/auth/mfa/enroll",
		fmt.Sprintf(`{"mfa_token":%q}`, token), tenant)
}

// TestRestrictedEnrollRejectsCrossTenantToken 覆盖 AUTH-33：受限绑定必须先做租户准入
// 并比对事务归属。伪造 X-Tenant-ID 不得借他人事务绑定认证器。
func TestRestrictedEnrollRejectsCrossTenantToken(t *testing.T) {
	f := newNeedsMFAFixture(t, true, false)
	token := restrictedEnrollToken(t, f.login(t, "t_1"))

	w := f.enrollWithToken(t, "t_2", token)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("cross-tenant enroll status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeInvalidMFAChallenge {
		t.Fatalf("code = %q, want %q", env.Error.Code, response.CodeInvalidMFAChallenge)
	}
	if strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("cross-tenant enroll must not disclose a secret: %s", w.Body.String())
	}
}

// TestRestrictedEnrollRequiresTenantAdmission 覆盖 AUTH-33：受限绑定先过 Admit。
// 没有租户事实时不得凭 token 绑定，也不得回落成默认租户。
func TestRestrictedEnrollRequiresTenantAdmission(t *testing.T) {
	f := newNeedsMFAFixture(t, true, false)
	token := restrictedEnrollToken(t, f.login(t, "t_1"))

	w := f.enrollWithToken(t, "", token)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("tenantless enroll status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeTenantMissing {
		t.Fatalf("code = %q, want %q", env.Error.Code, response.CodeTenantMissing)
	}
	if strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("tenantless enroll must not disclose a secret: %s", w.Body.String())
	}
}

// TestRestrictedEnrollRejectsStaleEvidence 覆盖 AUTH-33：绑定会改写账号状态，
// 因此事务签发后推进的凭据代际必须让旧事务失效，而不是继续绑定。
func TestRestrictedEnrollRejectsStaleEvidence(t *testing.T) {
	f := newNeedsMFAFixture(t, true, false)
	token := restrictedEnrollToken(t, f.login(t, "t_1"))
	// 密码重置/全局下线在事务签发后推进代际。
	f.users.byID["u1"].CredentialVersion = 2

	w := f.enrollWithToken(t, "t_1", token)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("stale enroll status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeUnauthorized {
		t.Fatalf("code = %q, want %q", env.Error.Code, response.CodeUnauthorized)
	}
	if strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("stale evidence must not disclose a secret: %s", w.Body.String())
	}
}

// TestRestrictedEnrollAdmissionFailureFailsClosed 覆盖 AUTH-33：准入不可用时
// 受限绑定必须 fail-closed 上抛原错误，不得降级为「默认放行」。
func TestRestrictedEnrollAdmissionFailureFailsClosed(t *testing.T) {
	f := newNeedsMFAFixture(t, true, false)
	token := restrictedEnrollToken(t, f.login(t, "t_1"))
	f.adm.SetErr(response.NewAPIError(response.CodeStateUnavailable, "admission unavailable", nil))

	w := f.enrollWithToken(t, "t_1", token)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("admission failure status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("code = %q, want %q", env.Error.Code, response.CodeStateUnavailable)
	}
	if strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("admission failure must not disclose a secret: %s", w.Body.String())
	}
}

// TestNeedsMFAWrappedChallengeErrorKeepsPreciseStatus 覆盖 AUTH-33：
// 被 %w 包装过的 *APIError 必须保留自己的状态码，不得退化成通用 503。
func TestNeedsMFAWrappedChallengeErrorKeepsPreciseStatus(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	token := needMFAtoken(t, f.login(t, "t_1"))
	throttled := response.NewAPIError(response.CodeTooManyRequests, "challenge store throttled", nil)
	f.rebuildRouter(&failingChallengeStore{err: fmt.Errorf("mfachallenge: consume: %w", throttled)})

	w := f.verify(t, "t_1", token, "000000")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeTooManyRequests {
		t.Fatalf("code = %q, want %q", env.Error.Code, response.CodeTooManyRequests)
	}
}

// TestNeedsMFAWrappedInvalidChallengeStaysUniform 守护包装不改变统一文案：
// 包装过的 ErrInvalidChallenge 仍是 401 INVALID_MFA_CHALLENGE。
func TestNeedsMFAWrappedInvalidChallengeStaysUniform(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	token := needMFAtoken(t, f.login(t, "t_1"))
	f.rebuildRouter(&failingChallengeStore{
		err: fmt.Errorf("mfachallenge: consume: %w", mfachallenge.ErrInvalidChallenge),
	})

	w := f.verify(t, "t_1", token, "000000")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeInvalidMFAChallenge {
		t.Fatalf("code = %q, want %q", env.Error.Code, response.CodeInvalidMFAChallenge)
	}
}
