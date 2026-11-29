package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type memClients struct {
	clients map[string]*handler.Client
}

func (c *memClients) GetByClientID(ctx context.Context, tenantID, clientID string) (*handler.Client, error) {
	key := tenantID + ":" + clientID
	if cl, ok := c.clients[key]; ok {
		return cl, nil
	}
	return nil, errors.New("not found")
}

// newOIDCRouter 用默认放行的准入桩装配路由。
func newOIDCRouter() (*handler.OIDCRouter, *handler.Client, *oidc.KeyManager) {
	return newOIDCRouterWithAdmission(tenantadmission.NewStubAdmission())
}

// newOIDCRouterWithAdmission 用给定准入实现装配路由。
// admission 是构造必需依赖，因此「事后替换准入」的测试写法必须改为重建路由器。
func newOIDCRouterWithAdmission(adm tenantadmission.TenantAdmission) (*handler.OIDCRouter, *handler.Client, *oidc.KeyManager) {
	store := newMemStore()
	addUser(store, "13800000001", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy())
	uc := usecase.NewAuthUsecase(store, store, caps, lock, adm)

	km := oidc.NewKeyManager("https://auth.example.com")
	km.GenerateKey()
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, adm)

	cl := &handler.Client{
		TenantID: "t_1", ClientID: "app1", RedirectURI: "https://app.example.com/cb", Name: "测试应用",
	}
	clients := &memClients{clients: map[string]*handler.Client{"t_1:app1": cl}}
	return handler.NewOIDCRouter(flow, km, clients, uc, "https://auth.example.com", adm), cl, km
}

func TestDiscovery(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var env response.Envelope
	json.Unmarshal(w.Body.Bytes(), &env)
	data := env.Data.(map[string]any)
	if data["issuer"] != "https://auth.example.com" {
		t.Fatalf("issuer = %v", data["issuer"])
	}
	if data["token_endpoint"] == nil || data["jwks_uri"] == nil {
		t.Fatal("missing endpoints")
	}
}

func TestJWKSEndpoint(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/jwks", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var jwks struct{ Keys []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &jwks); err != nil {
		t.Fatal(err)
	}
	if len(jwks.Keys) != 1 {
		t.Fatalf("keys = %d", len(jwks.Keys))
	}
	if jwks.Keys[0]["alg"] != "RS256" {
		t.Fatalf("alg = %v", jwks.Keys[0]["alg"])
	}
}

func TestFullOIDCFlow(t *testing.T) {
	r, _, _ := newOIDCRouter()

	// 1. 生成 PKCE
	verifier, _ := oidc.GenerateCodeVerifier()
	challenge := oidc.CodeChallenge(verifier)

	// 2. authorize（带账密，模块 6 会改为 SSO Session）
	q := url.Values{}
	q.Set("tenant_id", "t_1")
	q.Set("client_id", "app1")
	q.Set("redirect_uri", "https://app.example.com/cb")
	q.Set("response_type", "code")
	q.Set("scope", "openid profile")
	q.Set("state", "xyz")
	q.Set("code_challenge", challenge)
	q.Set("identifier", "13800000001")
	q.Set("password", "Str0ng!Pass")

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+q.Encode(), nil))
	if w.Code != http.StatusFound {
		t.Fatalf("authorize status = %d, body = %s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	if !strings.Contains(location, "code=") || !strings.Contains(location, "state=xyz") {
		t.Fatalf("location = %q", location)
	}
	code := strings.Split(strings.Split(location, "code=")[1], "&")[0]

	// 3. token
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("client_id", "app1")
	form.Set("redirect_uri", "https://app.example.com/cb")
	req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("token status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	json.Unmarshal(w.Body.Bytes(), &env)
	tokens := env.Data.(map[string]any)
	accessToken := tokens["access_token"].(string)
	if tokens["token_type"] != "Bearer" || tokens["refresh_token"] == nil {
		t.Fatalf("tokens = %v", tokens)
	}

	// 4. userinfo
	req = httptest.NewRequest("GET", "/oauth2/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("userinfo status = %d, body = %s", w.Code, w.Body.String())
	}
	var env2 response.Envelope
	json.Unmarshal(w.Body.Bytes(), &env2)
	info := env2.Data.(map[string]any)
	if info["tid"] != "t_1" {
		t.Fatalf("userinfo = %v", info)
	}
}

func TestTokenRefresh(t *testing.T) {
	r, _, _ := newOIDCRouter()
	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge": {oidc.CodeChallenge(verifier)},
		"identifier":     {"13800000001"}, "password": {"Str0ng!Pass"},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+q.Encode(), nil))
	code := strings.Split(strings.Split(w.Header().Get("Location"), "code=")[1], "&")[0]

	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code},
		"code_verifier": {verifier}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"},
	}
	req := httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var env response.Envelope
	json.Unmarshal(w.Body.Bytes(), &env)
	refreshToken := env.Data.(map[string]any)["refresh_token"].(string)

	form2 := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	req = httptest.NewRequest("POST", "/oauth2/token", strings.NewReader(form2.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestAuthorizeRejectsUnknownClient(t *testing.T) {
	r, _, _ := newOIDCRouter()
	q := url.Values{"tenant_id": {"t_1"}, "client_id": {"evil"}, "response_type": {"code"}}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+q.Encode(), nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d", w.Code)
	}
}

func TestUserinfoRejectsBadToken(t *testing.T) {
	r, _, _ := newOIDCRouter()
	req := httptest.NewRequest("GET", "/oauth2/userinfo", nil)
	req.Header.Set("Authorization", "Bearer garbage.token.here")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d", w.Code)
	}
}

// --- SSO 测试辅助 ---

func newSSOEnabledRouter() (*handler.OIDCRouter, *sso.MemoryStore) {
	r, _, _ := newOIDCRouter()
	sessions := sso.NewMemoryStore()
	r.SetSSO(sessions, sessionissue.NewStub(sessions))
	r.SetRevocations(oidc.NewMemoryRevocationStore())
	return r, sessions
}

func TestSSOLoginCreatesSession(t *testing.T) {
	r, sessions := newSSOEnabledRouter()
	body := `{"identifier":"13800000001","password":"Str0ng!Pass"}`
	req := httptest.NewRequest("POST", "/api/v1/sso/login", strings.NewReader(body))
	req.Header.Set("X-Tenant-ID", "t_1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var sessionID string
	for _, c := range w.Result().Cookies() {
		if c.Name == "iam_sso" && c.Value != "" && c.HttpOnly {
			sessionID = c.Value
			if c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.MaxAge != domain.DefaultTenantConfig().Auth.SSOSessionTTL {
				t.Fatalf("cookie attributes drifted: %+v", c)
			}
		}
	}
	if sessionID == "" {
		t.Fatal("SSO cookie not set")
	}
	// Cookie 必须对应一条真实持久化的会话，否则「登录成功」只是发了个空壳。
	sess, err := sessions.Get(context.Background(), "t_1", sessionID)
	if err != nil || sess.UserID == "" {
		t.Fatalf("cookie %q has no backing session: %v", sessionID, err)
	}
}

func TestSSOLoginDisabledByTenant(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOEnabled = false
	// 关闭 SSO 的事实由准入 seam 承载（sessionissue 的唯一策略来源）；
	// 准入在构造期注入，因此这里用关闭 SSO 的准入桩重建路由。
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	r, _, _ := newOIDCRouterWithAdmission(adm)
	r.SetSSO(sessions, issuer)

	req := httptest.NewRequest("POST", "/api/v1/sso/login", strings.NewReader(`{"identifier":"13800000001","password":"Str0ng!Pass"}`))
	req.Header.Set("X-Tenant-ID", "t_1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

// TestAuthorizeFallsBackToPasswordWhenSSODisabled 覆盖 /oauth2/authorize 的
// 「SSO 关闭 → 账密兜底」语义：它与 sso/login 的「关闭 SSO → 403」是两条不同语义，
// 不能被合并。租户关闭 SSO 时 authorize 仍须签发授权码。
func TestAuthorizeFallsBackToPasswordWhenSSODisabled(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOEnabled = false
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	r, _, _ := newOIDCRouterWithAdmission(adm)

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge": {oidc.CodeChallenge(verifier)},
		"identifier":     {"13800000001"}, "password": {"Str0ng!Pass"},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+q.Encode(), nil))

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body = %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "code=") {
		t.Fatalf("SSO-disabled authorize must still issue a code via password fallback, got %q", loc)
	}
	if adm.CallCount() < 1 {
		t.Fatalf("authorize must pass admission, calls = %d", adm.CallCount())
	}
}

// TestAuthorizeFailsClosedOnAdmissionUnavailable 证明 authorize 的准入失败是
// 503 且不签发授权码：ssoConfig 的两级回退（default config / configs）已删除，
// 没有「拿不到策略就按默认策略继续」的路径。
func TestAuthorizeFailsClosedOnAdmissionUnavailable(t *testing.T) {
	stub := tenantadmission.NewStubAdmission()
	stub.SetErr(tenantadmission.UnavailableDenial())
	r, _, _ := newOIDCRouterWithAdmission(stub)

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge": {oidc.CodeChallenge(verifier)},
		"identifier":     {"13800000001"}, "password": {"Str0ng!Pass"},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+q.Encode(), nil))

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Fatalf("denied authorize must not redirect with a code, got %q", loc)
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope: %v (body = %s)", err, w.Body.String())
	}
	if env.Success || env.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("expected %s, got %+v", response.CodeStateUnavailable, env.Error)
	}
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1", stub.CallCount())
	}
}

func TestSilentAuthWithSSOSession(t *testing.T) {
	r, sessions := newSSOEnabledRouter()
	// 先建 SSO session
	sess, _ := sessions.Create(context.Background(), "t_1", "u1", time.Hour)

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge": {oidc.CodeChallenge(verifier)}, "prompt": {"none"},
	}
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+q.Encode(), nil)
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "code=") {
		t.Fatalf("silent auth should issue code, got %q", loc)
	}
}

func TestSilentAuthWithoutSessionReturnsLoginRequired(t *testing.T) {
	r, _ := newSSOEnabledRouter()
	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge": {oidc.CodeChallenge(verifier)}, "prompt": {"none"}, "state": {"xyz"},
	}
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+q.Encode(), nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d", w.Code)
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "error=login_required") || !strings.Contains(loc, "state=xyz") {
		t.Fatalf("expected login_required error, got %q", loc)
	}
}

func TestSSOLogoutRevokesSessions(t *testing.T) {
	r, sessions := newSSOEnabledRouter()
	sess, _ := sessions.Create(context.Background(), "t_1", "u1", time.Hour)

	req := httptest.NewRequest("POST", "/api/v1/sso/logout", nil)
	req.Header.Set("X-Tenant-ID", "t_1")
	req.Header.Set("X-User-ID", "u1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if _, err := sessions.Get(context.Background(), "t_1", sess.ID); err != sso.ErrNoSession {
		t.Fatal("session should be revoked")
	}
	// Cookie 应被清除
	for _, c := range w.Result().Cookies() {
		if c.Name == "iam_sso" && c.MaxAge < 0 {
			return
		}
	}
	t.Fatal("SSO cookie not cleared")
}
