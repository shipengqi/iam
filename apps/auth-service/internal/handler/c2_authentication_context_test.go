package handler_test

import (
	"context"
	"encoding/base64"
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
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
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

const c2Issuer = "https://auth.example.com"

// c2Fixture 是 C2 认证上下文的完整装配：真实签发器 + 一次性事务存储 +
// 因子读取器 + 真实 MFA 管理器，只有准入与会话存储是进程内实现。
type c2Fixture struct {
	auth       *handler.Router
	oidc       *handler.OIDCRouter
	uc         *usecase.AuthUsecase
	sessions   sso.Store
	challenges mfachallenge.Store
	issuer     *sessionissue.Issuer
	adm        *tenantadmission.StubAdmission
	manager    *mfa.Manager
	factors    *authn.MemoryFactorReader
	users      *memStore
	cfg        domain.TenantConfig
}

func newC2Fixture(t *testing.T, mutate func(*domain.TenantConfig)) *c2Fixture {
	t.Helper()
	cfg := domain.DefaultTenantConfig()
	if mutate != nil {
		mutate(&cfg)
	}
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))

	users := newMemStore()
	addUser(users, "13800000001", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	challenges := mfachallenge.NewMemoryStore()
	factors := authn.NewMemoryFactorReader()
	factors.Set("t_1", "u1", authn.Factors{Password: true})
	uc := usecase.New(usecase.Deps{
		Reader: users, Writer: users, Captchas: captcha.NewGate(caps), Lockout: lock,
		Admission: adm, Challenges: challenges, Factors: factors,
		OrgPolicies: testsupport.BaselineOrgPolicy{},
	})

	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.NewWithTransactions(adm, sessions,
		authtxn.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)))
	if err != nil {
		t.Fatal(err)
	}

	manager := mfa.NewManager("IAM", mfa.NewMemoryStore())

	authRouter := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA:        manager,
		Subject: handler.NewSubjectResolver(sessions, nil),
		Challenges: challenges,
		SessionIss: issuer,
		Issuer:     c2Issuer,
	})

	client := &handler.Client{
		TenantID: "t_1", ClientID: "app1", Status: "active", ClientType: "public",
		TokenEndpointAuthMethod: "none", RedirectURIs: []string{"https://app.example.com/cb"},
		GrantTypes: []string{"authorization_code", "refresh_token"},
		Scopes:     []string{"openid", "profile"}, ResourceAudiences: []string{oidc.UserinfoAudience},
	}
	clients := &memClients{clients: map[string]*handler.Client{"t_1:app1": client}}
	keys := oidc.NewKeyManager(c2Issuer, oidc.NewTestGate(nil, clients, nil, oidc.AdminAudience))
	if _, err := keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), keys, adm, clients)
	oidcRouter := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: keys, Clients: clients, Auth: uc,
		Issuer: c2Issuer, Admission: adm,
		Sessions: sessions, SessionIss: issuer,
	})

	return &c2Fixture{
		auth: authRouter, oidc: oidcRouter, uc: uc, sessions: sessions, challenges: challenges,
		issuer: issuer, adm: adm, manager: manager, factors: factors, users: users, cfg: cfg,
	}
}

// authorizationBinding 构造与 /authorize 完全一致的绑定 JSON 片段。
func authorizationBinding(verifier, state, nonce string) string {
	return fmt.Sprintf(`{"client_id":"app1","redirect_uri":"https://app.example.com/cb","response_type":"code",`+
		`"scope":"openid profile","state":%q,"nonce":%q,"code_challenge":%q,"code_challenge_method":"S256"}`,
		state, nonce, oidc.CodeChallenge(verifier))
}

func (f *c2Fixture) login(t *testing.T, extra string) *httptest.ResponseRecorder {
	t.Helper()
	body := `{"identifier":"13800000001","password":"Str0ng!Pass"` + extra + `}`
	return doJSON(t, f.auth, "POST", "/api/v1/auth/login", body, "t_1")
}

func (f *c2Fixture) authorize(t *testing.T, cookieID, state, nonce, verifier, txn string) *httptest.ResponseRecorder {
	t.Helper()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"scope": {"openid profile"}, "state": {state}, "nonce": {nonce},
		"code_challenge": {oidc.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	if txn != "" {
		q.Set("txn", txn)
	}
	query := q
	if txn == "" {
		// 无 txn 时参数必须经 PAR 投递；带 txn 的请求由服务端一次性事务承载。
		query = pushAuthorize(t, f.oidc, "", q, "")
	}
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+query.Encode(), nil)
	if cookieID != "" {
		req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: cookieID})
	}
	w := httptest.NewRecorder()
	f.oidc.ServeHTTP(w, req)
	return w
}

// passwordSession 直接建立一条「只有密码证据」的会话（模拟策略升级前的旧会话）。
func (f *c2Fixture) passwordSession(t *testing.T) *sso.Session {
	t.Helper()
	ctx := domain.WithCredentialVersion(authn.WithContext(context.Background(),
		authn.NewContext("t_1", "u1", 1, time.Now().Add(-time.Hour).UTC(), authn.MethodPassword)), 1)
	sess, err := f.sessions.Create(ctx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// exchangeCode 用授权码换 Token，返回解析后的 ID Token claims。
func (f *c2Fixture) exchangeCode(t *testing.T, code, verifier string) map[string]any {
	t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"code_verifier": {verifier}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"},
	}
	req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Tenant-ID", "t_1")
	w := httptest.NewRecorder()
	f.oidc.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("token status=%d body=%s", w.Code, w.Body.String())
	}
	var tokens struct {
		IDToken string `json:"id_token"`
		Scope   string `json:"scope"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tokens); err != nil {
		t.Fatal(err)
	}
	if tokens.IDToken == "" {
		t.Fatalf("id_token missing: %s", w.Body.String())
	}
	return decodeJWTPayload(t, tokens.IDToken)
}

func decodeJWTPayload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("malformed JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

// TestC01NonSSOLoginCompletesThisAuthorization 覆盖 P1-06/C01/C38：
// SSO 关闭时密码登录仍能完成本次授权，但不留下可跨应用复用的长期会话。
func TestC01NonSSOLoginCompletesThisAuthorization(t *testing.T) {
	f := newC2Fixture(t, func(c *domain.TenantConfig) { c.Auth.SSOEnabled = false })
	verifier, _ := oidc.GenerateCodeVerifier()
	login := f.login(t, `,"authorization":`+authorizationBinding(verifier, "st-1", "nonce-1"))
	if login.Code != http.StatusOK {
		t.Fatalf("login status=%d body=%s", login.Code, login.Body.String())
	}
	for _, c := range login.Result().Cookies() {
		if c.Name == sessionissue.CookieName && c.Value != "" {
			t.Fatal("SSO disabled must not deliver a reusable session")
		}
	}
	var env struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(login.Body.Bytes(), &env)
	rawURL, _ := env.Data["authorization_url"].(string)
	if rawURL == "" {
		t.Fatalf("authorization_url missing: %s", login.Body.String())
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse authorization_url: %v", err)
	}
	txn := parsed.Query().Get("txn")
	if txn == "" {
		t.Fatalf("transaction token missing in %s", rawURL)
	}

	// 用事务完成本次授权：应当直接签出授权码，且不建立会话。
	w := f.authorize(t, "", "st-1", "nonce-1", verifier, txn)
	if w.Code != http.StatusFound {
		t.Fatalf("authorize status=%d body=%s", w.Code, w.Body.String())
	}
	loc, _ := url.Parse(w.Header().Get("Location"))
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "st-1" {
		t.Fatalf("authorize location = %s", w.Header().Get("Location"))
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionissue.CookieName && c.Value != "" {
			t.Fatal("non-SSO authorization must not set a session cookie")
		}
	}
	if sess := len(sessionsOf(f)); sess != 0 {
		t.Fatalf("non-SSO login created %d reusable sessions", sess)
	}

	// Token 必须带真实认证方法，资源端才能判断保证等级。
	claims := f.exchangeCode(t, code, verifier)
	amr, _ := claims["amr"].([]any)
	if len(amr) != 1 || amr[0] != authn.MethodPassword {
		t.Fatalf("amr = %v, want [pwd]", claims["amr"])
	}
	if _, ok := claims["auth_time"].(float64); !ok {
		t.Fatalf("auth_time missing: %v", claims["auth_time"])
	}

	// 事务一次性：同一 txn 不能再次完成授权（按 OAuth 语义回 400，绝不签第二个 code）。
	again := f.authorize(t, "", "st-1", "nonce-1", verifier, txn)
	if again.Code != http.StatusBadRequest || strings.Contains(again.Header().Get("Location"), "code=") {
		t.Fatalf("replayed transaction status=%d body=%s", again.Code, again.Body.String())
	}
}

func sessionsOf(f *c2Fixture) []string {
	store, ok := f.sessions.(*sso.MemoryStore)
	if !ok {
		return nil
	}
	var ids []string
	for i := 1; i <= 8; i++ {
		if _, err := store.Get(context.Background(), "t_1", fmt.Sprintf("sess_%d", i)); err == nil {
			ids = append(ids, fmt.Sprintf("sess_%d", i))
		}
	}
	return ids
}

// TestC01TransactionCannotBeRedirected 守护绑定校验：事务只能完成它被签发时的那个授权请求。
func TestC01TransactionCannotBeRedirected(t *testing.T) {
	f := newC2Fixture(t, func(c *domain.TenantConfig) { c.Auth.SSOEnabled = false })
	verifier, _ := oidc.GenerateCodeVerifier()
	login := f.login(t, `,"authorization":`+authorizationBinding(verifier, "st-1", "nonce-1"))
	var env struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(login.Body.Bytes(), &env)
	rawURL, _ := env.Data["authorization_url"].(string)
	parsed, _ := url.Parse(rawURL)
	txn := parsed.Query().Get("txn")

	// 换一个 state（或 PKCE）都不得复用该事务。
	w := f.authorize(t, "", "st-other", "nonce-1", verifier, txn)
	if w.Code != http.StatusBadRequest || strings.Contains(w.Header().Get("Location"), "code=") {
		t.Fatalf("mismatched binding status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestC03FactorSelectionUsesWhatUserOwns 覆盖 C03/C34：只有 Passkey 的用户
// 不会被要求一个不存在的 TOTP；只验证密码时不记为已完成。
func TestC03FactorSelectionUsesWhatUserOwns(t *testing.T) {
	f := newC2Fixture(t, nil)
	user := f.users.byID["u1"]
	user.MFARequired = true
	f.factors.Set("t_1", "u1", authn.Factors{Password: true, WebAuthn: true})

	w := f.login(t, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeNeedsMFA {
		t.Fatalf("code = %q", env.Error.Code)
	}
	details, _ := env.Error.Details.(map[string]any)
	factors, _ := details["available_factors"].([]any)
	if len(factors) != 1 || factors[0] != authn.FactorWebAuthn {
		t.Fatalf("available_factors = %v, want [webauthn] (never totp)", details["available_factors"])
	}
}

// TestC04PolicyUpgradeBlocksOldPasswordSession 覆盖 N04/C04/C35：
// 旧密码会话在租户开启 RequireMFA 后不得直接换授权码。
func TestC04PolicyUpgradeBlocksOldPasswordSession(t *testing.T) {
	f := newC2Fixture(t, nil)
	sess := f.passwordSession(t)
	verifier, _ := oidc.GenerateCodeVerifier()

	before := f.authorize(t, sess.ID, "st-1", "n1", verifier, "")
	if before.Code != http.StatusFound || !strings.Contains(before.Header().Get("Location"), "code=") {
		t.Fatalf("baseline authorize = %d %s", before.Code, before.Header().Get("Location"))
	}

	// 策略升级：同一会话、同一凭据代际，但当前要求变了。
	upgraded := f.cfg
	upgraded.Auth.RequireMFA = true
	f.adm.SetAdmitted(tenantadmission.NewAdmission(upgraded, "", 2))

	after := f.authorize(t, sess.ID, "st-2", "n2", verifier, "")
	loc := after.Header().Get("Location")
	if after.Code != http.StatusFound || !strings.Contains(loc, "error=login_required") {
		t.Fatalf("authorize after policy upgrade = %d %s", after.Code, loc)
	}
	if strings.Contains(loc, "code=") {
		t.Fatalf("weak session must not receive an authorization code: %s", loc)
	}
}

// TestC42RecoveryCodeEntersRestrictedRebinding 覆盖 C42/C43/C44：
// 恢复码只进入受限恢复，重新绑定并确认新因子后才取得完整凭据，且恢复码一次性。
func TestC42RecoveryCodeEntersRestrictedRebinding(t *testing.T) {
	f := newC2Fixture(t, nil)
	user := f.users.byID["u1"]
	user.MFARequired = true
	f.factors.Set("t_1", "u1", authn.Factors{Password: true, TOTP: true})

	enrollment, err := f.manager.Enroll(context.Background(), "t_1", "u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	firstCode, _ := totp.GenerateCode(enrollment.Secret, time.Now().Add(-30*time.Second))
	if err := f.manager.Confirm(context.Background(), "t_1", "u1", firstCode); err != nil {
		t.Fatal(err)
	}

	// 1) 密码登录 → 还差因子。
	login := f.login(t, "")
	var env response.ErrorEnvelope
	_ = json.Unmarshal(login.Body.Bytes(), &env)
	details, _ := env.Error.Details.(map[string]any)
	token, _ := details["mfa_token"].(string)
	if token == "" {
		t.Fatalf("login details = %v", details)
	}

	// 2) 用恢复码验证 → 受限恢复，不签发任何凭据。
	recovery := enrollment.RecoveryCodes[0]
	verify := doJSON(t, f.auth, "POST", "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"code":%q,"mfa_token":%q}`, recovery, token), "t_1")
	if verify.Code != http.StatusUnauthorized {
		t.Fatalf("recovery verify status=%d body=%s", verify.Code, verify.Body.String())
	}
	for _, c := range verify.Result().Cookies() {
		if c.Name == sessionissue.CookieName && c.Value != "" {
			t.Fatal("recovery must not deliver a session before rebinding")
		}
	}
	var recEnv response.ErrorEnvelope
	_ = json.Unmarshal(verify.Body.Bytes(), &recEnv)
	if recEnv.Error.Code != response.CodeMFARecoveryRequired {
		t.Fatalf("code = %q, want %q", recEnv.Error.Code, response.CodeMFARecoveryRequired)
	}
	recDetails, _ := recEnv.Error.Details.(map[string]any)
	recoveryToken, _ := recDetails["mfa_token"].(string)
	if recoveryToken == "" {
		t.Fatalf("recovery token missing: %s", verify.Body.String())
	}

	// 3) 恢复码一次性：重新登录后用同一个码不再通过。
	login2 := f.login(t, "")
	var env2 response.ErrorEnvelope
	_ = json.Unmarshal(login2.Body.Bytes(), &env2)
	d2, _ := env2.Error.Details.(map[string]any)
	token2, _ := d2["mfa_token"].(string)
	replay := doJSON(t, f.auth, "POST", "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"code":%q,"mfa_token":%q}`, recovery, token2), "t_1")
	if replay.Code != http.StatusBadRequest {
		t.Fatalf("reused recovery code status=%d body=%s", replay.Code, replay.Body.String())
	}

	// 4) 受限恢复内重新绑定：绑定 + 确认新因子后完成认证。
	enroll := doJSON(t, f.auth, "POST", "/api/v1/auth/mfa/enroll",
		fmt.Sprintf(`{"mfa_token":%q}`, recoveryToken), "t_1")
	if enroll.Code != http.StatusOK {
		t.Fatalf("restricted enroll status=%d body=%s", enroll.Code, enroll.Body.String())
	}
	var enrolled struct {
		Data mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(enroll.Body.Bytes(), &enrolled)
	confirmCode, _ := totp.GenerateCode(enrolled.Data.Secret, time.Now())
	confirm := doJSON(t, f.auth, "POST", "/api/v1/auth/mfa/confirm",
		fmt.Sprintf(`{"mfa_token":%q,"code":%q}`, recoveryToken, confirmCode), "t_1")
	if confirm.Code != http.StatusOK {
		t.Fatalf("restricted confirm status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	cookie := iamSSOCookie(t, confirm)
	sess, err := f.sessions.Get(context.Background(), "t_1", cookie.Value)
	if err != nil {
		t.Fatal(err)
	}
	// 恢复码不是可复用的认证保证：最终证据是密码 + 新因子。
	if sess.AuthContext().Has(authn.MethodRecoveryCode) {
		t.Fatalf("methods = %v, recovery code must not remain as evidence", sess.Methods)
	}
	if !sess.AuthContext().Has(authn.MethodTOTP) || !sess.AuthContext().Has(authn.MethodPassword) {
		t.Fatalf("methods = %v, want password + otp", sess.Methods)
	}

	// 5) 新会话满足当前策略，可以换授权码。
	verifier, _ := oidc.GenerateCodeVerifier()
	authRes := f.authorize(t, cookie.Value, "st-9", "n9", verifier, "")
	if authRes.Code != http.StatusFound || !strings.Contains(authRes.Header().Get("Location"), "code=") {
		t.Fatalf("authorize after rebinding = %d %s", authRes.Code, authRes.Header().Get("Location"))
	}
}

// flakySessionStore 让会话建立失败一次，用来验证「验证已完成、签发失败」的同次恢复。
type flakySessionStore struct {
	*sso.MemoryStore
	failures int
}

func (s *flakySessionStore) Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*sso.Session, error) {
	if s.failures > 0 {
		s.failures--
		return nil, errors.New("session store down")
	}
	return s.MemoryStore.Create(ctx, tenantID, userID, ttl)
}

// TestC45CompletedVerificationIsRecoverable 覆盖 N19/C45：签发失败时，
// 同一 token + 同一验证码重试只做签发，不重新消费 TOTP 时间步。
func TestC45CompletedVerificationIsRecoverable(t *testing.T) {
	f := newC2Fixture(t, nil)
	user := f.users.byID["u1"]
	user.MFARequired = true
	f.factors.Set("t_1", "u1", authn.Factors{Password: true, TOTP: true})

	enrollment, err := f.manager.Enroll(context.Background(), "t_1", "u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	firstCode, _ := totp.GenerateCode(enrollment.Secret, time.Now().Add(-30*time.Second))
	if err := f.manager.Confirm(context.Background(), "t_1", "u1", firstCode); err != nil {
		t.Fatal(err)
	}

	flaky := &flakySessionStore{MemoryStore: sso.NewMemoryStore(), failures: 1}
	issuer, err := sessionissue.NewWithTransactions(f.adm, flaky,
		authtxn.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)))
	if err != nil {
		t.Fatal(err)
	}
	// 签发 seam 是构造期依赖：重建完整 Router，而不是事后替换 issuer。
	f.auth = testsupport.AuthRouter(f.uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA:        f.manager,
		Subject: handler.NewSubjectResolver(flaky, nil),
		Challenges: f.challenges,
		SessionIss: issuer,
		Issuer:     c2Issuer,
	})

	login := f.login(t, "")
	var env response.ErrorEnvelope
	_ = json.Unmarshal(login.Body.Bytes(), &env)
	details, _ := env.Error.Details.(map[string]any)
	token, _ := details["mfa_token"].(string)

	code, _ := totp.GenerateCode(enrollment.Secret, time.Now())
	first := doJSON(t, f.auth, "POST", "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"code":%q,"mfa_token":%q}`, code, token), "t_1")
	if first.Code != http.StatusServiceUnavailable {
		t.Fatalf("first verify status=%d body=%s", first.Code, first.Body.String())
	}

	// 同一时间步的同一个码：若实现重新验证，会被 last_used_step 拒绝。
	retry := doJSON(t, f.auth, "POST", "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"code":%q,"mfa_token":%q}`, code, token), "t_1")
	if retry.Code != http.StatusOK {
		t.Fatalf("retry status=%d body=%s", retry.Code, retry.Body.String())
	}
}

// failingFactorReader 让因子读取失败，验证判定不可得时 fail-closed。
type failingFactorReader struct{ err error }

func (r failingFactorReader) Factors(context.Context, string, string) (authn.Factors, error) {
	return authn.Factors{}, r.err
}

// TestC39UnknownFactorStateIs503 覆盖 C39：无法确认因子状态时不得按「无因子」放行或降级。
func TestC39UnknownFactorStateIs503(t *testing.T) {
	f := newC2Fixture(t, nil)
	user := f.users.byID["u1"]
	user.MFARequired = true

	// 用同一条装配重建用例，只替换因子读取器为故障实现。
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	uc := usecase.New(usecase.Deps{
		Reader: f.users, Writer: f.users, Captchas: captcha.NewGate(caps), Lockout: lock,
		Admission: f.adm, Challenges: f.challenges,
		Factors: failingFactorReader{err: errors.New("db down")}, OrgPolicies: testsupport.BaselineOrgPolicy{},
	})
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop())

	w := doJSON(t, router, "POST", "/api/v1/auth/login",
		`{"identifier":"13800000001","password":"Str0ng!Pass"}`, "t_1")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestC33BrowserCannotDeclareAssurance 覆盖 C33：浏览器不能自行声明「已完成 MFA」。
func TestC33BrowserCannotDeclareAssurance(t *testing.T) {
	f := newC2Fixture(t, nil)
	w := doJSON(t, f.auth, "POST", "/api/v1/auth/login",
		`{"identifier":"13800000001","password":"Str0ng!Pass","mfa_verified":true,"amr":["pwd","otp"]}`, "t_1")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}
