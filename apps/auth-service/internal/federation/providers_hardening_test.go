package federation

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
	sdk "github.com/iam-platform/iam/packages/go/sdk"
)

// newDiscoveryServer 是一个只提供 well-known 文档的最小 OIDC IdP，
// 返回的计数器让测试能直接看到「打了多少次 discovery」。
func newDiscoveryServer(t *testing.T, healthy *atomic.Bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		if healthy != nil && !healthy.Load() {
			http.Error(w, "idp unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                server.URL,
			"authorization_endpoint":                server.URL + "/authorize",
			"token_endpoint":                        server.URL + "/token",
			"userinfo_endpoint":                     server.URL + "/userinfo",
			"jwks_uri":                              server.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	}))
	t.Cleanup(server.Close)
	return server, hits
}

// TestOIDCDiscoveryIsCachedPerConfig 守护 AUTH-20 的 discovery 缓存：
// 旧实现每次 Begin/Authenticate 都调 sdk.New，一次登录要打两遍 well-known，
// 并且是每请求一次的外部依赖放大。
func TestOIDCDiscoveryIsCachedPerConfig(t *testing.T) {
	server, hits := newDiscoveryServer(t, nil)
	provider := newOIDCProvider()
	cfg := domain.IdPConfig{OIDC: &domain.OIDCIdPConfig{Issuer: server.URL, ClientID: "rp", ClientSecret: "secret"}}

	// 一次 sdk.New = Discover 一次 + 补 PAR 端点一次，共 2 个 GET。
	for i := 0; i < 3; i++ {
		if _, err := provider.client(context.Background(), cfg, "http://localhost/callback"); err != nil {
			t.Fatalf("client #%d: %v", i, err)
		}
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("discovery hits = %d, want 2 (cached after the first call)", got)
	}

	// redirect_uri 不同意味着换码请求体不同，必须是独立条目而不是共用客户端。
	if _, err := provider.client(context.Background(), cfg, "http://localhost/link/callback"); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 4 {
		t.Fatalf("discovery hits = %d, want 4 (distinct redirect_uri is a distinct entry)", got)
	}

	// 过期后必须重新 discovery：缓存不能把端点文档永久钉死。
	provider.discovery.now = func() time.Time { return time.Now().Add(2 * oidcDiscoveryTTL) }
	if _, err := provider.client(context.Background(), cfg, "http://localhost/callback"); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 6 {
		t.Fatalf("discovery hits = %d, want 6 (expired entry must be refreshed)", got)
	}
}

// TestOIDCDiscoveryFailureIsNotCached 守护缓存不做负缓存：
// IdP 恢复后下一次登录必须能重新 discovery，而不是被一次失败钉死一个 TTL。
func TestOIDCDiscoveryFailureIsNotCached(t *testing.T) {
	healthy := &atomic.Bool{}
	healthy.Store(false)
	server, _ := newDiscoveryServer(t, healthy)
	provider := newOIDCProvider()
	cfg := domain.IdPConfig{OIDC: &domain.OIDCIdPConfig{Issuer: server.URL, ClientID: "rp"}}

	if _, err := provider.client(context.Background(), cfg, "http://localhost/callback"); err == nil {
		t.Fatal("unavailable IdP must not produce a client")
	}
	healthy.Store(true)
	if _, err := provider.client(context.Background(), cfg, "http://localhost/callback"); err != nil {
		t.Fatalf("discovery must be retried after a failure: %v", err)
	}
}

// TestOIDCDiscoverySharedByConcurrentLogins 守护并发首登只打一次 discovery：
// 重启后的登录高峰不应该把 IdP 的 well-known 打成放大器。
func TestOIDCDiscoverySharedByConcurrentLogins(t *testing.T) {
	server, hits := newDiscoveryServer(t, nil)
	cache := newOIDCDiscoveryCache(oidcDiscoveryTTL)
	sdkCfg := sdk.Config{Issuer: server.URL, ClientID: "rp", RedirectURI: "http://localhost/callback"}

	done := make(chan error, 8)
	for i := 0; i < cap(done); i++ {
		go func() {
			_, err := cache.client(context.Background(), sdkCfg)
			done <- err
		}()
	}
	for i := 0; i < cap(done); i++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent discovery: %v", err)
		}
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("discovery hits = %d, want 2 (one discovery shared by all callers)", got)
	}
}

// TestGitHubEmailLookupRequiresOKStatus 守护 GitHub 邮箱回填的两个缺陷：
// 不检查 /user/emails 状态码，以及不限制响应大小。
func TestGitHubEmailLookupRequiresOKStatus(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gh-token", "token_type": "bearer"})
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42, "login": "octocat", "name": "Octo"})
		case "/user/emails":
			// 上游错误页恰好是合法 JSON 数组：状态码不对就不能当邮箱用。
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`[{"email":"leak@example.com","primary":true}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	identity := authenticateGitHub(t, server.URL)
	if identity.Subject != "42" {
		t.Fatalf("subject = %q, want the github id", identity.Subject)
	}
	if identity.Email != "" {
		t.Fatalf("email = %q, want empty: a failed response must not supply an email", identity.Email)
	}
}

// TestGitHubEmailLookupReadsPrimaryAddress 证明上限与状态码检查没有顺手
// 把正常路径也关掉：200 的响应仍然取到 primary 且已验证的邮箱。
func TestGitHubEmailLookupReadsPrimaryAddress(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gh-token", "token_type": "bearer"})
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 7, "login": "octocat"})
		case "/user/emails":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"email": "secondary@example.com", "primary": false, "verified": true},
				{"email": "primary@example.com", "primary": true, "verified": true},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	if got := authenticateGitHub(t, server.URL).Email; got != "primary@example.com" {
		t.Fatalf("email = %q, want the primary address", got)
	}
}

// TestGitHubEmailLookupRejectsUnverifiedPrimary 守护 AUTH-32：primary 但未验证的
// 邮箱不能进入身份档案——按邮箱链接或建号会把它当作已验证事实。
func TestGitHubEmailLookupRejectsUnverifiedPrimary(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gh-token", "token_type": "bearer"})
		case "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 8, "login": "octocat"})
		case "/user/emails":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"email": "unverified@example.com", "primary": true, "verified": false},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	if got := authenticateGitHub(t, server.URL).Email; got != "" {
		t.Fatalf("email = %q, want empty: an unverified primary address must not be used", got)
	}
}

// TestGitHubProfileResponseIsSizeLimited 守护出站响应上限：上游返回超大 body
// 时必须失败，而不是把它整体读进内存。
func TestGitHubProfileResponseIsSizeLimited(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "gh-token", "token_type": "bearer"})
		case "/user":
			_, _ = w.Write([]byte(`{"id":1,"login":"` + strings.Repeat("x", maxProviderBodyBytes) + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	cfg := githubConfig(server.URL)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/gh/callback?code=c1", nil)
	if _, err := (GitHubProvider{}).Authenticate(context.Background(), nil, cfg, "http://localhost/cb", req, StateData{}); err == nil {
		t.Fatal("an oversized github profile must not decode")
	}
}

func githubConfig(baseURL string) domain.IdPConfig {
	return domain.IdPConfig{GitHub: &domain.GitHubIdPConfig{
		ClientID: "cid", ClientSecret: "secret",
		TokenURL: baseURL + "/token", APIURL: baseURL,
	}}
}

func authenticateGitHub(t *testing.T, baseURL string) *domain.FederatedIdentity {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/gh/callback?code=c1", nil)
	identity, err := (GitHubProvider{}).Authenticate(context.Background(), nil, githubConfig(baseURL), "http://localhost/cb", req, StateData{})
	if err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	return identity
}

// TestCASValidationRespectsHTTPTimeout 守护 CAS 票据校验不再走
// http.DefaultClient：上游不回包时必须在超时预算内失败。
func TestCASValidationRespectsHTTPTimeout(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer server.Close()
	defer close(release)

	original := federationHTTPClient
	federationHTTPClient = &http.Client{Timeout: 100 * time.Millisecond}
	defer func() { federationHTTPClient = original }()

	cfg := domain.IdPConfig{CAS: &domain.CASIdPConfig{BaseURL: server.URL}}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/federation/cas/callback?ticket=t1", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	if _, err := (CASProvider{}).Authenticate(ctx, nil, cfg, "http://localhost/cb", req, StateData{}); err == nil {
		t.Fatal("a hanging CAS server must not be treated as a successful validation")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("CAS validation waited %s: the outbound client has no timeout", elapsed)
	}
}

// TestAlipayClientUsesTimedOutHTTPClient 守护支付宝 SDK 不再退化为
// http.DefaultClient（它自己的默认值就是无超时客户端）。
func TestAlipayClientUsesTimedOutHTTPClient(t *testing.T) {
	appPriv, aliPub := testAlipayKeyPair(t)
	client, err := alipayClient(&domain.AlipayIdPConfig{
		AppID: "ali_app", PrivateKey: appPriv, AlipayPublicKey: aliPub,
	})
	if err != nil {
		t.Fatal(err)
	}
	if client.Client == nil || client.Client.Timeout != federationHTTPTimeout {
		t.Fatalf("alipay http client = %+v, want the shared %s client", client.Client, federationHTTPTimeout)
	}
}

// TestLDAPRejectsOversizedLoginBody 守护 LDAP 这条绕过 httpsurface.DecodeJSON
// 的路径：请求体上限必须在适配器内部独立生效，并且对调用方是一个 400，
// 而不是被 handler 折成 503「服务不可用」。
func TestLDAPRejectsOversizedLoginBody(t *testing.T) {
	body := `{"username":"u","password":"` + strings.Repeat("x", httpmiddleware.MaxJSONBodyBytes) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/federation/ldap/login", strings.NewReader(body))
	cfg := domain.IdPConfig{LDAP: &domain.LDAPIdPConfig{URL: "ldap://127.0.0.1:1"}}

	_, err := (LDAPProvider{}).Authenticate(context.Background(), nil, cfg, "", req, StateData{})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation || apiErr.Message != "request body too large" {
		t.Fatalf("oversized ldap login body = %v, want 400 request body too large", err)
	}
}

// TestLDAPHonorsContextCancellation 守护建连前的取消：已经取消的请求
// 不应该再去碰网络（旧实现会一直等到 dial 自己超时）。
func TestLDAPHonorsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/federation/ldap/login",
		strings.NewReader(`{"username":"u","password":"p"}`))
	cfg := domain.IdPConfig{LDAP: &domain.LDAPIdPConfig{URL: "ldap://192.0.2.1:389"}}

	_, err := (LDAPProvider{}).Authenticate(ctx, nil, cfg, "", req, StateData{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

// TestLDAPOperationsTimeOut 守护连接级超时：一个接受连接却永不回包的
// LDAP 服务不能让 Bind 无限等下去。
func TestLDAPOperationsTimeOut(t *testing.T) {
	original := ldapTimeout
	ldapTimeout = 100 * time.Millisecond
	defer func() { ldapTimeout = original }()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// 持有连接但从不回包，模拟半死的 LDAP 服务。
			go func(c net.Conn) { <-done; _ = c.Close() }(conn)
		}
	}()

	cfg := domain.IdPConfig{LDAP: &domain.LDAPIdPConfig{
		URL: "ldap://" + listener.Addr().String(), BindDN: "cn=admin", BindPassword: "pw",
	}}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/federation/ldap/login",
		strings.NewReader(`{"username":"u","password":"p"}`))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	if _, err := (LDAPProvider{}).Authenticate(ctx, nil, cfg, "", req, StateData{}); err == nil {
		t.Fatal("a silent ldap server must not authenticate")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("ldap bind waited %s: the connection has no operation timeout", elapsed)
	}
}
