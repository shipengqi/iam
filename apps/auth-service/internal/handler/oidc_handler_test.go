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
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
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
	return nil, oidc.ErrClientNotFound
}

func (c *memClients) Userinfo(_ context.Context, tenant, user string) (*domain.User, error) {
	return &domain.User{ID: user, TenantID: tenant, Status: "active", DisplayName: "Test User"}, nil
}

// newOIDCRouter 用默认放行的准入桩装配路由。
func newOIDCRouter(configure ...func(*testsupport.OIDCRouterOptions)) (*handler.OIDCRouter, *handler.Client, *oidc.KeyManager) {
	return newOIDCRouterWithAdmission(tenantadmission.NewStubAdmission(), configure...)
}

// newOIDCRouterWithAdmission 用给定准入实现装配路由。
// admission 是构造必需依赖，因此「事后替换准入」的测试写法必须改为重建路由器。
func newOIDCRouterWithAdmission(adm tenantadmission.TenantAdmission, configure ...func(*testsupport.OIDCRouterOptions)) (*handler.OIDCRouter, *handler.Client, *oidc.KeyManager) {
	return newOIDCRouterWithGate(oidc.NewTestGate(nil, nil, nil, ""), adm, configure...)
}

// newOIDCRouterWithGate lets tests inject an explicit deterministic gate
// instead of mutating a key manager after construction.
func newOIDCRouterWithGate(gate credentialgate.Gate, adm tenantadmission.TenantAdmission, configure ...func(*testsupport.OIDCRouterOptions)) (*handler.OIDCRouter, *handler.Client, *oidc.KeyManager) {
	store := newMemStore()
	addUser(store, "13800000001", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	// 生产链路用请求级 memo 包装准入；测试基建对齐这一层，才能断言重复 Admit 被合并。
	memoized := tenantadmission.NewRequestMemoized(adm)
	uc := testsupport.AuthUsecase(store, store, caps, lock, memoized)

	km := oidc.NewKeyManager("https://auth.example.com", gate)
	km.GenerateKey("")

	cl := &handler.Client{
		RedirectURIs: []string{"https://app.example.com/cb"}, PostLogoutRedirectURIs: []string{"https://app.example.com/logout"},
		Status: "active", ClientType: "public", TokenEndpointAuthMethod: "none",
		GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "profile"}, ResourceAudiences: []string{oidc.UserinfoAudience},
		TenantID: "t_1", ClientID: "app1", RedirectURI: "https://app.example.com/cb", Name: "测试应用",
	}
	clients := &memClients{clients: map[string]*handler.Client{"t_1:app1": cl}}
	flow := oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), km, memoized, clients)
	opts := testsupport.OIDCRouterOptions{
		Flow: flow, Keys: km, Clients: clients, Auth: uc,
		Issuer: "https://auth.example.com", Admission: memoized,
	}
	for _, fn := range configure {
		fn(&opts)
	}
	return testsupport.OIDCRouter(opts), cl, km
}

func TestDiscovery(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var data map[string]any
	json.Unmarshal(w.Body.Bytes(), &data)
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
	r, sessions := newSSOEnabledRouter()
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 生成 PKCE
	verifier, _ := oidc.GenerateCodeVerifier()
	challenge := oidc.CodeChallenge(verifier)

	// 2. authorize：账密不再走 query，必须先有 SSO Session。
	q := url.Values{}
	q.Set("tenant_id", "t_1")
	q.Set("client_id", "app1")
	q.Set("redirect_uri", "https://app.example.com/cb")
	q.Set("response_type", "code")
	q.Set("scope", "openid profile")
	q.Set("state", "xyz")
	q.Set("code_challenge_method", "S256")
	q.Set("code_challenge", challenge)

	w := httptest.NewRecorder()
	authReq := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil)
	authReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	r.ServeHTTP(w, authReq)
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
	var tokens map[string]any
	json.Unmarshal(w.Body.Bytes(), &tokens)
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
	var info map[string]any
	json.Unmarshal(w.Body.Bytes(), &info)
	if info["sub"] != "u1" || info["roles"] != nil {
		t.Fatalf("userinfo = %v", info)
	}
}

func TestTokenRefresh(t *testing.T) {
	r, sessions := newSSOEnabledRouter()
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)},
	}
	w := httptest.NewRecorder()
	authReq := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil)
	authReq.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	r.ServeHTTP(w, authReq)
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
	var tokens map[string]any
	json.Unmarshal(w.Body.Bytes(), &tokens)
	refreshToken := tokens["refresh_token"].(string)

	form2 := url.Values{"client_id": {"app1"}, "grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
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
	// 未知客户端在 PAR 阶段就被拒绝（client authentication failed），
	// 不会走到 authorize——PAR 是参数进入系统的唯一入口。
	w := pushAuthorizeRaw(t, r, "", q, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestUserinfoRejectsBadToken(t *testing.T) {
	r, _, _ := newOIDCRouter()
	req := httptest.NewRequest("GET", "/oauth2/userinfo", nil)
	req.Header.Set("Authorization", "Bearer garbage.token.here")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
}

// --- SSO 测试辅助 ---

func newSSOEnabledRouter() (*handler.OIDCRouter, *sso.MemoryStore) {
	sessions := sso.NewMemoryStore()
	r, _, _ := newOIDCRouter(func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = sessionissue.NewStub(sessions)
		// 登出必须真的删掉会话：用带会话 sink 的作废 seam，而不是只有标记的 MemorySink。
		o.Revocation = platformcred.New(
			authcred.NewRedisSink(oidc.NewMemoryRevocationStore(), sessions), nil, time.Hour)
	})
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
	r, _, _ := newOIDCRouterWithAdmission(adm, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = issuer
	})

	req := httptest.NewRequest("POST", "/api/v1/sso/login", strings.NewReader(`{"identifier":"13800000001","password":"Str0ng!Pass"}`))
	req.Header.Set("X-Tenant-ID", "t_1")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", w.Code)
	}
}

// TestAuthorizeWithoutSessionReturnsLoginRequired 覆盖 /oauth2/authorize 的
// 「没有 SSO 会话 → login_required 回跳」语义：GET query 不再接受账密兜底，
// 密码绝不能出现在 URL 中（日志/历史/Referer）。它与 sso/login 的
// 「关闭 SSO → 403」是两条不同语义，不能被合并。
//
// 本用例刻意不带 SSO Cookie：它证明的是「没有可复用会话时回 login_required」。
// 「租户明确关闭 SSO 时不得接受仍然有效的 SSO 会话」是另一个维度，由
// TestAuthorizeRejectsSSOSessionWhenTenantDisabledSSO 覆盖——那条必须真的种一条会话，
// 否则会退化成本用例已覆盖的这一半（见 6a7395a 的回归报告）。
func TestAuthorizeWithoutSessionReturnsLoginRequired(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOEnabled = false
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	r, _, _ := newOIDCRouterWithAdmission(adm)

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)},
		"state": {"xyz"},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil))

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body = %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "error=login_required") || strings.Contains(loc, "code=") {
		t.Fatalf("no-session authorize must redirect with login_required and no code, got %q", loc)
	}
	if adm.CallCount() < 1 {
		t.Fatalf("authorize must pass admission, calls = %d", adm.CallCount())
	}
}

// TestAuthorizeIgnoresCredentialsInQuery 守安全边界：即使 query 里带了正确的
// identifier/password，也不能在 authorize 上完成账密认证（密码会进日志/历史/Referer）。
func TestAuthorizeIgnoresCredentialsInQuery(t *testing.T) {
	r, _ := newSSOEnabledRouter()
	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)}, "state": {"xyz"},
	}
	w := httptest.NewRecorder()
	// 参数走 PAR（合法授权请求），账密仍刻意留在 authorize 的 query 上：
	// 它们必须被忽略，不能被当成一次静默认证。
	query := pushAuthorize(t, r, "", q, "")
	query.Set("identifier", "13800000001")
	query.Set("password", "Str0ng!Pass")
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+query.Encode(), nil))
	loc := w.Header().Get("Location")
	if w.Code != http.StatusFound || !strings.Contains(loc, "error=login_required") || strings.Contains(loc, "code=") {
		t.Fatalf("query credentials must not authenticate: status=%d location=%q", w.Code, loc)
	}
}

// TestAuthorizeRejectsSSOSessionWhenTenantDisabledSSO 守的是 oidc_handler.go 中
// authorize 的那句 `if policy.SSOEnabled`：租户显式关闭 SSO 后，
// 即使请求携带一个仍然有效的 iam_sso Cookie，也不得被静默认证、不得签发授权码。
//
// 为什么必须单独一条：TestAuthorizeWithoutSessionReturnsLoginRequired 不带 SSO Cookie，
// 短路在「没有可复用会话」处就成立，`policy.SSOEnabled` 这一维根本没被求值。把
// `&& policy.SSOEnabled` 删掉后那条用例仍然全绿——这正是上一轮回归里发现的唯一盲区
// （删掉策略判定无人报警）。因此这里必须走带会话的装配路径，并真的种一条会话。
//
// 与 TestAuthorizeFailsClosedOnAdmissionUnavailable 的分工：那条守「准入失败」，
// 本条守「准入成功后 SSO 开关仍生效」，两者是不同维度，不可互相替代。
// TestAuthorizeWithoutSessionDeduplicatesAdmission 证明无会话分支的两处 Admit
// （ssoConfig / Flow.Authorize）经请求级 memo 合并后，底层准入只被调用 1 次。
func TestAuthorizeWithoutSessionDeduplicatesAdmission(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOEnabled = false
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	r, _, _ := newOIDCRouterWithAdmission(adm)

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil))

	loc := w.Header().Get("Location")
	if w.Code != http.StatusFound || !strings.Contains(loc, "error=login_required") {
		t.Fatalf("authorize failed: status=%d location=%q", w.Code, loc)
	}
	if got := adm.CallCount(); got != 1 {
		t.Fatalf("bottom admission calls = %d, want 1 (Admit sites must dedupe via request memo)", got)
	}
}

func TestAuthorizeRejectsSSOSessionWhenTenantDisabledSSO(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOEnabled = false
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	// 关键：注入真实 session store，让会话分支活着（否则本用例测不到 SSO 开关）。
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatalf("build session issuer: %v", err)
	}
	r, _, _ := newOIDCRouterWithAdmission(adm, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = issuer
	})
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatalf("seed sso session: %v", err)
	}

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)}, "prompt": {"none"}, "state": {"xyz"},
	}
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body = %s", w.Code, w.Body.String())
	}
	loc := w.Header().Get("Location")
	if strings.Contains(loc, "code=") {
		t.Fatalf("tenant with SSO disabled must not silently authenticate an SSO session, got %q", loc)
	}
	if !strings.Contains(loc, "error=login_required") {
		t.Fatalf("expected error=login_required, got %q", loc)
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
	q := url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)},
		"identifier": {"13800000001"}, "password": {"Str0ng!Pass"},
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil))

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Fatalf("denied authorize must not redirect with a code, got %q", loc)
	}
	var env struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope: %v (body = %s)", err, w.Body.String())
	}
	if env.Error != "temporarily_unavailable" {
		t.Fatalf("expected %s, got %+v", response.CodeStateUnavailable, env.Error)
	}
	// 这条计数断言是唯一能抓住「ssoConfig 恢复 default-config 回退」的断言，不可删：
	// 一旦 ssoConfig 在 err != nil 时返回 DefaultTenantConfig().Auth，流程会继续走到
	// auth.Login，而 Login 内部的 configFor 会再 Admit 一次同样失败 —— 所以上面三条
	// 状态断言（503 / 无 Location / error.code == STATE_UNAVAILABLE）全部照旧通过，
	// 只有这里的 CallCount 从 1 变成 2。删掉它守卫就静默失效。
	if stub.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1（回退默认策略会让 Login 再 Admit 一次变 2）", stub.CallCount())
	}
}

func TestSilentAuthWithSSOSession(t *testing.T) {
	r, sessions := newSSOEnabledRouter()
	// 先建 SSO session
	sess, _ := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)}, "prompt": {"none"},
	}
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil)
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
	q := url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)}, "prompt": {"none"}, "state": {"xyz"},
	}
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil)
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
	sess, _ := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)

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

// --- authorize 会话存储故障（C5a2-2） ---

// failingSessionStore 让 Get 返回注入的错误，其余方法委托给内存实现。
// 计数既用于证明「确实读了一次」，也用于证明失败路径没有继续向下游发起账密认证。
type failingSessionStore struct {
	*sso.MemoryStore
	getErr error
	gets   int
}

func (s *failingSessionStore) Get(ctx context.Context, tenantID, sessionID string) (*sso.Session, error) {
	s.gets++
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.MemoryStore.Get(ctx, tenantID, sessionID)
}

func authorizeQuery(verifier string) url.Values {
	return url.Values{"scope": {"openid profile"},
		"tenant_id": {"t_1"}, "client_id": {"app1"},
		"redirect_uri": {"https://app.example.com/cb"}, "response_type": {"code"},
		"code_challenge_method": {"S256"}, "code_challenge": {oidc.CodeChallenge(verifier)},
	}
}

// TestAuthorizeFailsClosedOnSessionStoreFailure 是 C5a2-2 的核心断言：
// 会话读失败（非 ErrNoSession）必须 503，既不能签发 code，也不能退化成账密认证。
// 「没有退化」的证据：准入只被调用 1 次（退化成账密会让 auth.Login 再 Admit 一次）。
func TestAuthorizeFailsClosedOnSessionStoreFailure(t *testing.T) {
	adm := tenantadmission.NewStubAdmission()
	sessions := &failingSessionStore{
		MemoryStore: sso.NewMemoryStore(),
		getErr:      errors.New("redis: connection refused"),
	}
	r, _, _ := newOIDCRouterWithAdmission(adm, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = sessionissue.NewStub(sessions)
	})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", authorizeQuery(verifier), "").Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: "sess_1"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Fatalf("session store failure must not redirect with a code, got %q", loc)
	}
	var env struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode error envelope: %v (body = %s)", err, w.Body.String())
	}
	if env.Error != "temporarily_unavailable" {
		t.Fatalf("expected %s, got %+v", response.CodeStateUnavailable, env.Error)
	}
	if sessions.gets != 1 {
		t.Fatalf("session gets = %d, want 1", sessions.gets)
	}
	// 退化到账密（query 密码兜底已移除）会让 Login 再 Admit 一次变 2；这里必须是 1。
	if adm.CallCount() != 1 {
		t.Fatalf("admission calls = %d, want 1（账密兜底复活会让它变成 2）", adm.CallCount())
	}
}

// TestAuthorizeErrNoSessionReturnsLoginRequired 守反向语义：真正的「没有会话」
// 不是基础设施故障，应正常回跳 login_required，不能被 fail-closed 误伤成 503。
func TestAuthorizeErrNoSessionReturnsLoginRequired(t *testing.T) {
	adm := tenantadmission.NewStubAdmission()
	sessions := &failingSessionStore{MemoryStore: sso.NewMemoryStore(), getErr: sso.ErrNoSession}
	r, _, _ := newOIDCRouterWithAdmission(adm, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = sessionissue.NewStub(sessions)
	})

	verifier, _ := oidc.GenerateCodeVerifier()
	req := httptest.NewRequest("GET", "/oauth2/authorize?"+pushAuthorize(t, r, "", authorizeQuery(verifier), "").Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: "sess_gone"})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302; body = %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "error=login_required") || strings.Contains(loc, "code=") {
		t.Fatalf("ErrNoSession must redirect to login_required without a code, got %q", loc)
	}
	if sessions.gets != 1 {
		t.Fatalf("session gets = %d, want 1", sessions.gets)
	}
}

// TestEndSessionRevokesAndRedirects RP-Initiated Logout：id_token_hint 验签后
// 撤销该用户凭据并回跳已注册客户端同源 URL。
func TestEndSessionRevokesAndRedirects(t *testing.T) {
	r, _, km := newOIDCRouter()
	token, err := km.Sign(oidc.TokenClaims{Purpose: "id",
		Subject: "u1", Audience: "app1", TenantID: "t_1", SessionID: "sid1",
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	u := "/oauth2/end_session?id_token_hint=" + url.QueryEscape(token) +
		"&client_id=app1&post_logout_redirect_uri=" + url.QueryEscape("https://app.example.com/logout")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u, nil))
	if w.Code != http.StatusFound || w.Header().Get("Location") != "https://app.example.com/logout" {
		t.Fatalf("status = %d, location = %q, body = %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
}

// TestEndSessionRejectsOpenRedirect 非同源回调必须拒绝（防开放重定向）。
func TestEndSessionRejectsOpenRedirect(t *testing.T) {
	r, _, km := newOIDCRouter()
	token, _ := km.Sign(oidc.TokenClaims{Purpose: "id", Subject: "u1", Audience: "app1", TenantID: "t_1"}, time.Hour)
	u := "/oauth2/end_session?id_token_hint=" + url.QueryEscape(token) +
		"&client_id=app1&post_logout_redirect_uri=" + url.QueryEscape("https://evil.example.com/phish")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u, nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if loc := w.Header().Get("Location"); loc != "" {
		t.Fatalf("must not redirect to unregistered origin, got %q", loc)
	}
}

// TestEndSessionRequiresHint 无 id_token_hint 时拒绝，不接受未验签身份。
func TestEndSessionRequiresHint(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/oauth2/end_session", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", w.Code)
	}
}

// TestDiscoveryAdvertisesEndSession discovery 必须暴露标准登出端点。
func TestDiscoveryAdvertisesEndSession(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	if !strings.Contains(w.Body.String(), "end_session_endpoint") {
		t.Fatalf("discovery missing end_session_endpoint: %s", w.Body.String())
	}
}

// TestDiscoveryDeclaresSupportedCapabilities discovery 声明必须与实现一致。
func TestDiscoveryDeclaresSupportedCapabilities(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/openid-configuration", nil))
	body := w.Body.String()
	for _, field := range []string{
		"introspection_endpoint", "response_modes_supported", "prompt_values_supported",
		"acr_values_supported", "claims_supported", "revocation_endpoint_auth_methods_supported",
		"introspection_endpoint_auth_methods_supported", "claims_parameter_supported",
	} {
		if !strings.Contains(body, field) {
			t.Fatalf("discovery missing %s: %s", field, body)
		}
	}
	if !strings.Contains(body, "client_credentials") {
		t.Fatalf("discovery must declare client_credentials: %s", body)
	}
}
