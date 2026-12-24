package handler_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// TestC2RealDependencies 在真实 PostgreSQL + Redis 下验收 C2 的指定边界：
//   - 首登强制绑定（TOTP 加密落库、恢复码持久、会话权威性版本检查）；
//   - 真实会话/授权码/Token 承载 amr 与 auth_time；
//   - 策略升级后旧密码会话不能直接换码；
//   - 关闭 SSO 时一次性授权事务完成本次授权且不建立长期会话。
//
// 本测试不使用内存替身：只跳过 B1_DB_DSN / B1_REDIS_ADDR 未配置的本机环境。
func TestC2RealDependencies(t *testing.T) {
	gdb, _, tid, uid := dbtest.New(t)
	addr := os.Getenv("B1_REDIS_ADDR")
	if addr == "" {
		t.Fatal("B1_REDIS_ADDR is required for C2 real dependency verification")
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	if err := rdb.Ping(context.Background()).Err(); err != nil {
		t.Fatalf("redis unavailable: %v", err)
	}
	database := db.New(gdb)
	state := credentialstate.New(database)

	// 真实租户策略：首登强制 MFA + 允许 SSO。
	setC2Policy(t, gdb, tid, `{"require_mfa":true,"sso_enabled":true}`, 2)
	hash, _ := bcrypt.GenerateFromPassword([]byte("Str0ng!Pass"), 12)
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Updates(map[string]any{
		"password_hash": string(hash), "mfa_required": true, "credential_version": 1,
	}).Error; err != nil {
		t.Fatal(err)
	}
	app := domain.App{
		ID: "app_c2", TenantID: tid, ClientID: "c2-rp", Status: "active",
		ClientType: "public", TokenEndpointAuthMethod: "none", Name: "C2 RP",
		RedirectURIs: `["https://rp.example.com/cb"]`, GrantTypes: `["authorization_code","refresh_token"]`,
		Scopes: `["openid","profile"]`, ResourceAudiences: `["iam-userinfo"]`,
		PostLogoutRedirectURIs: "[]", AllowedOrigins: "[]",
	}
	if err := gdb.Create(&app).Error; err != nil {
		t.Fatalf("client fixture: %v", err)
	}
	t.Cleanup(func() { _ = gdb.Where("tenant_id = ?", tid).Delete(&domain.App{}).Error })

	adm := tenantadmission.NewService(tenantadmission.NewGormTenantSource(database), os.Getenv("AUTH_REGION"), 0)
	users := usecase.NewGormUserStore(database)
	challenges := mfachallenge.NewRedisStore(rdb)
	uc := usecase.New(usecase.Deps{
		Reader: users, Writer: users, Captchas: captcha.NewGate(captcha.NewMemoryStore()),
		Lockout:   lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		Admission: adm, Challenges: challenges,
		Factors:     authn.NewGormFactorReader(database), // 真实 authenticators 表
		OrgPolicies: orgmfapolicy.NewGormReader(database),
	})

	sessions := sso.NewVersionedStore(sso.NewRedisStore(rdb), state)
	issuer, err := sessionissue.NewWithTransactions(adm, sessions,
		authtxn.New(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts)))
	if err != nil {
		t.Fatal(err)
	}

	mfaStore, err := mfa.NewGormSecretStore(database, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	manager := mfa.NewManager("C2 verification", mfaStore)

	authRouter := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA:        manager,
		Subject: handler.NewSubjectResolver(sessions, nil),
		Challenges: challenges,
		SessionIss: issuer,
	})

	issuerURL := "https://auth.example.com"
	clients := handler.NewGormClientReader(database)
	revocations := oidc.NewRedisRevocationStore(rdb)
	gate := oidc.NewTestGate(nil, clients, revocations, oidc.AdminAudience)
	keys := oidc.NewKeyManager(issuerURL, gate, oidc.AdminAudience)
	if _, err := keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	credRevocation := platformcred.New(authcred.NewRedisSink(revocations, sessions), nil, oidc.DefaultRevocationTTL)
	flow := oidc.NewFlow(oidc.NewRedisCodeStore(rdb),
		oidc.NewVersionedRefreshStore(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts),
			credRevocation, gate, oidc.NewRedisCommitBackend(rdb)), keys, adm, clients)
	oidcRouter := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Flow: flow, Keys: keys, Clients: clients, Auth: uc,
		Issuer: issuerURL, Admission: adm,
		Sessions: sessions, SessionIss: issuer,
		Revocation: credRevocation,
	})

	combined := handler.NewCombinedRouter(handler.CombinedRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{Admission: adm}), Auth: authRouter, OIDC: oidcRouter,
	})
	verifier, _ := oidc.GenerateCodeVerifier()

	// ── 阶段 1：首登强制绑定 ────────────────────────────────────────────────
	login := doJSON(t, combined, "POST", "/api/v1/auth/login",
		fmt.Sprintf(`{"identifier":%q,"password":"Str0ng!Pass"}`, uid), tid)
	if login.Code != http.StatusUnauthorized {
		t.Fatalf("first login status=%d body=%s", login.Code, login.Body.String())
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(login.Body.Bytes(), &env)
	if env.Error.Code != response.CodeMFAEnrollmentRequired {
		t.Fatalf("first login code = %q, want %q; body=%s", env.Error.Code, response.CodeMFAEnrollmentRequired, login.Body.String())
	}
	details, _ := env.Error.Details.(map[string]any)
	enrollToken, _ := details["mfa_token"].(string)
	if enrollToken == "" {
		t.Fatalf("enrollment token missing: %s", login.Body.String())
	}
	if hasCookie(login, sessionissue.CookieName) {
		t.Fatal("restricted enrollment must not issue a session")
	}

	enroll := doJSON(t, combined, "POST", "/api/v1/auth/mfa/enroll",
		fmt.Sprintf(`{"mfa_token":%q}`, enrollToken), tid)
	if enroll.Code != http.StatusOK {
		t.Fatalf("enroll status=%d body=%s", enroll.Code, enroll.Body.String())
	}
	var enrolled struct {
		Data mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(enroll.Body.Bytes(), &enrolled)
	if len(enrolled.Data.RecoveryCodes) != 10 {
		t.Fatalf("recovery batch size = %d", len(enrolled.Data.RecoveryCodes))
	}
	// 真实 DB 中必须存在待确认、加密的认证器，且用户仍是 pending（不能靠 flag 放行）。
	var pending domain.Authenticator
	if err := gdb.Where("tenant_id = ? AND user_id = ? AND kind = 'totp'", tid, uid).First(&pending).Error; err != nil {
		t.Fatalf("persisted authenticator: %v", err)
	}
	if pending.Status != domain.AuthenticatorPending || !strings.HasPrefix(pending.SecretCiphertext, "mfa:v1:") {
		t.Fatalf("authenticator state = %+v", pending.Status)
	}

	firstCode, _ := totp.GenerateCode(enrolled.Data.Secret, time.Now())
	confirm := doJSON(t, combined, "POST", "/api/v1/auth/mfa/confirm",
		fmt.Sprintf(`{"mfa_token":%q,"code":%q}`, enrollToken, firstCode), tid)
	if confirm.Code != http.StatusOK {
		t.Fatalf("confirm status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	cookie := cookieValue(t, confirm, sessionissue.CookieName)
	sess, err := sessions.Get(context.Background(), tid, cookie)
	if err != nil {
		t.Fatalf("authoritative session: %v", err)
	}
	subject := sess.AuthContext()
	if !subject.Has(authn.MethodPassword) || !subject.Has(authn.MethodTOTP) {
		t.Fatalf("session methods = %v, want pwd + otp", sess.Methods)
	}
	// 授权码 → Token：必须携带真实方法与认证时间。
	authorizeURL := realAuthorizeURL(t, combined, tid, "c2-rp", "https://rp.example.com/cb", verifier, "st-1", "n-1")
	authReq := httptest.NewRequest("GET", authorizeURL, nil)
	authReq.Header.Set("X-Tenant-ID", tid)
	authReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: cookie})
	authRes := httptest.NewRecorder()
	combined.ServeHTTP(authRes, authReq)
	if authRes.Code != http.StatusFound || !strings.Contains(authRes.Header().Get("Location"), "code=") {
		t.Fatalf("authorize status=%d location=%s body=%s", authRes.Code, authRes.Header().Get("Location"), authRes.Body.String())
	}
	code := queryParam(t, authRes.Header().Get("Location"), "code")
	claims := realExchange(t, combined, tid, code, verifier)
	amr, _ := claims["amr"].([]any)
	if len(amr) != 2 {
		t.Fatalf("ID token amr = %v, want [pwd otp]", claims["amr"])
	}
	if _, ok := claims["auth_time"].(float64); !ok {
		t.Fatalf("ID token auth_time missing: %v", claims["auth_time"])
	}

	// ── 阶段 2：策略升级后旧密码会话不能直接换码 ──────────────────────────
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Update("mfa_required", false).Error; err != nil {
		t.Fatal(err)
	}
	setC2Policy(t, gdb, tid, `{"require_mfa":false,"sso_enabled":true}`, 3)
	weakLogin := doJSON(t, combined, "POST", "/api/v1/auth/login",
		fmt.Sprintf(`{"identifier":%q,"password":"Str0ng!Pass"}`, uid), tid)
	if weakLogin.Code != http.StatusOK {
		t.Fatalf("password-only login status=%d body=%s", weakLogin.Code, weakLogin.Body.String())
	}
	weakCookie := cookieValue(t, weakLogin, sessionissue.CookieName)
	weakSession, err := sessions.Get(context.Background(), tid, weakCookie)
	if err != nil || weakSession.AuthContext().Has(authn.MethodTOTP) {
		t.Fatalf("weak session = %+v, err=%v", weakSession, err)
	}
	setC2Policy(t, gdb, tid, `{"require_mfa":true,"sso_enabled":true}`, 4)
	upgradedReq := httptest.NewRequest("GET", realAuthorizeURL(t, combined, tid, "c2-rp", "https://rp.example.com/cb", verifier, "st-2", "n-2"), nil)
	upgradedReq.Header.Set("X-Tenant-ID", tid)
	upgradedReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: weakCookie})
	upgradedRes := httptest.NewRecorder()
	combined.ServeHTTP(upgradedRes, upgradedReq)
	loc := upgradedRes.Header().Get("Location")
	if upgradedRes.Code != http.StatusFound || !strings.Contains(loc, "error=login_required") || strings.Contains(loc, "code=") {
		t.Fatalf("policy upgrade response = %d %s", upgradedRes.Code, loc)
	}

	// ── 阶段 3：关闭 SSO 时一次性授权事务完成本次授权 ──────────────────────
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Update("mfa_required", false).Error; err != nil {
		t.Fatal(err)
	}
	setC2Policy(t, gdb, tid, `{"require_mfa":false,"sso_enabled":false}`, 5)
	binding := fmt.Sprintf(`{"client_id":"c2-rp","redirect_uri":"https://rp.example.com/cb","response_type":"code",`+
		`"scope":"openid profile","state":"st-3","nonce":"n-3","code_challenge":%q,"code_challenge_method":"S256"}`,
		oidc.CodeChallenge(verifier))
	nonSSOLogin := doJSON(t, combined, "POST", "/api/v1/auth/login",
		fmt.Sprintf(`{"identifier":%q,"password":"Str0ng!Pass","authorization":%s}`, uid, binding), tid)
	if nonSSOLogin.Code != http.StatusOK {
		t.Fatalf("non-SSO login status=%d body=%s", nonSSOLogin.Code, nonSSOLogin.Body.String())
	}
	if hasCookie(nonSSOLogin, sessionissue.CookieName) {
		t.Fatal("SSO disabled must not deliver a session")
	}
	var loginEnv struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(nonSSOLogin.Body.Bytes(), &loginEnv)
	nonSSOURL, _ := loginEnv.Data["authorization_url"].(string)
	if nonSSOURL == "" {
		t.Fatalf("authorization_url missing: %s", nonSSOLogin.Body.String())
	}
	parsed, _ := url.Parse(nonSSOURL)
	txnReq := httptest.NewRequest("GET", parsed.RequestURI(), nil)
	txnRes := httptest.NewRecorder()
	combined.ServeHTTP(txnRes, txnReq)
	if txnRes.Code != http.StatusFound || !strings.Contains(txnRes.Header().Get("Location"), "code=") {
		t.Fatalf("transaction authorize status=%d location=%s body=%s", txnRes.Code, txnRes.Header().Get("Location"), txnRes.Body.String())
	}
	if hasCookie(txnRes, sessionissue.CookieName) {
		t.Fatal("non-SSO transaction must not establish a session")
	}
	txnCode := queryParam(t, txnRes.Header().Get("Location"), "code")
	txnClaims := realExchange(t, combined, tid, txnCode, verifier)
	if amr, _ := txnClaims["amr"].([]any); len(amr) != 1 || amr[0] != authn.MethodPassword {
		t.Fatalf("non-SSO token amr = %v", txnClaims["amr"])
	}

	// 一次性事务不能再次完成授权。
	replay := httptest.NewRecorder()
	combined.ServeHTTP(replay, txnReq)
	if replay.Code != http.StatusBadRequest || strings.Contains(replay.Header().Get("Location"), "code=") {
		t.Fatalf("transaction replay = %d %s", replay.Code, replay.Body.String())
	}

	// ── 阶段 4：恢复码一次性且只能进入受限恢复 ────────────────────────────
	setC2Policy(t, gdb, tid, `{"require_mfa":true,"sso_enabled":true}`, 6)
	if err := gdb.Model(&domain.User{}).Where("id = ?", uid).Update("mfa_required", true).Error; err != nil {
		t.Fatal(err)
	}
	recoveryLogin := doJSON(t, combined, "POST", "/api/v1/auth/login",
		fmt.Sprintf(`{"identifier":%q,"password":"Str0ng!Pass"}`, uid), tid)
	var recEnv response.ErrorEnvelope
	_ = json.Unmarshal(recoveryLogin.Body.Bytes(), &recEnv)
	recDetails, _ := recEnv.Error.Details.(map[string]any)
	recToken, _ := recDetails["mfa_token"].(string)
	if recToken == "" {
		t.Fatalf("recovery login details = %v", recDetails)
	}
	recoveryCode := enrolled.Data.RecoveryCodes[0]
	recoveryRes := doJSON(t, combined, "POST", "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"code":%q,"mfa_token":%q}`, recoveryCode, recToken), tid)
	if recoveryRes.Code != http.StatusUnauthorized {
		t.Fatalf("recovery verify status=%d body=%s", recoveryRes.Code, recoveryRes.Body.String())
	}
	var restricted response.ErrorEnvelope
	_ = json.Unmarshal(recoveryRes.Body.Bytes(), &restricted)
	if restricted.Error.Code != response.CodeMFARecoveryRequired {
		t.Fatalf("recovery code = %q, want %q", restricted.Error.Code, response.CodeMFARecoveryRequired)
	}
	if hasCookie(recoveryRes, sessionissue.CookieName) {
		t.Fatal("recovery must not issue full credentials")
	}
	// 同一个恢复码不能再次使用。
	secondLogin := doJSON(t, combined, "POST", "/api/v1/auth/login",
		fmt.Sprintf(`{"identifier":%q,"password":"Str0ng!Pass"}`, uid), tid)
	var second response.ErrorEnvelope
	_ = json.Unmarshal(secondLogin.Body.Bytes(), &second)
	secondDetails, _ := second.Error.Details.(map[string]any)
	secondToken, _ := secondDetails["mfa_token"].(string)
	reuse := doJSON(t, combined, "POST", "/api/v1/auth/mfa/verify",
		fmt.Sprintf(`{"code":%q,"mfa_token":%q}`, recoveryCode, secondToken), tid)
	if reuse.Code != http.StatusBadRequest {
		t.Fatalf("reused recovery code status=%d body=%s", reuse.Code, reuse.Body.String())
	}
}

// setC2Policy 更新策略并递增版本：准入服务的 version 对账据此立即重载。
func setC2Policy(t *testing.T, gdb *gorm.DB, tid, authPolicy string, version int64) {
	t.Helper()
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tid).
		Updates(map[string]any{"auth_policy": authPolicy, "policy_version": version}).Error; err != nil {
		t.Fatalf("set policy: %v", err)
	}
}

func realAuthorizeURL(t *testing.T, h http.Handler, tid, clientID, redirect string, verifier, state, nonce string) string {
	t.Helper()
	q := url.Values{
		"tenant_id": {tid}, "client_id": {clientID}, "redirect_uri": {redirect},
		"response_type": {"code"}, "scope": {"openid profile"}, "state": {state}, "nonce": {nonce},
		"code_challenge": {oidc.CodeChallenge(verifier)}, "code_challenge_method": {"S256"},
	}
	return "/oauth2/authorize?" + pushAuthorize(t, h, "", q, "").Encode()
}

func realExchange(t *testing.T, h http.Handler, tid, code, verifier string) map[string]any {
	t.Helper()
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"client_id": {"c2-rp"}, "redirect_uri": {"https://rp.example.com/cb"},
	}
	req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Tenant-ID", tid)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("token status=%d body=%s", w.Code, w.Body.String())
	}
	var res struct {
		IDToken string `json:"id_token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	parts := strings.Split(res.IDToken, ".")
	if len(parts) != 3 {
		t.Fatalf("id_token missing: %s", w.Body.String())
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func cookieValue(t *testing.T, w *httptest.ResponseRecorder, name string) string {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.Value != "" {
			return c.Value
		}
	}
	t.Fatalf("cookie %s missing: %s", name, w.Body.String())
	return ""
}

func hasCookie(w *httptest.ResponseRecorder, name string) bool {
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.Value != "" {
			return true
		}
	}
	return false
}

func queryParam(t *testing.T, location, key string) string {
	t.Helper()
	u, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get(key)
}
