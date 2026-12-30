package federation

import (
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/response"

	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	saml "github.com/crewjam/saml"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
)

type fakeProviderStore struct {
	providers map[string]*domain.IdentityProvider
}

func (f *fakeProviderStore) Get(ctx context.Context, tenantID, key string) (*domain.IdentityProvider, error) {
	p, ok := f.providers[key]
	if !ok {
		return nil, ErrProviderNotFound
	}
	return p, nil
}

func (f *fakeProviderStore) List(ctx context.Context, tenantID string) ([]domain.IdentityProvider, error) {
	out := make([]domain.IdentityProvider, 0, len(f.providers))
	for _, p := range f.providers {
		out = append(out, *p)
	}
	return out, nil
}

type fakeResolver struct{ user *domain.User }

func (f *fakeResolver) Resolve(ctx context.Context, tenantID, providerKey string, ident *domain.FederatedIdentity, cfg domain.IdPConfig) (*domain.User, error) {
	return f.user, nil
}

func newTestService(t *testing.T, providers map[string]*domain.IdentityProvider, opts ...Option) *Service {
	t.Helper()
	samlProvider, err := NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return NewService(
		&fakeProviderStore{providers: providers}, NewMemoryStateStore(),
		&fakeResolver{user: &domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}},
		sessionissue.NewStub(sso.NewMemoryStore()), "http://localhost:18080", samlProvider, completiontest.ForUser(&domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}, tenantadmission.NewStubAdmission()),
		opts...,
	)
}

func TestOIDCFederationRoundTrip(t *testing.T) {
	fixture := newC1OIDCFixture(t, "client-1", "secret", "ext-1", "token-1", map[string]any{"sub": "ext-1", "email": "alice@example.com", "name": "Alice", "groups": []string{"dev"}})
	server := fixture.server

	cfg, _ := json.Marshal(domain.IdPConfig{
		JITProvisioning: true, LinkByEmail: true,
		OIDC: &domain.OIDCIdPConfig{Issuer: server.URL, ClientID: "client-1", ClientSecret: "secret"},
	})
	svc := newTestService(t, map[string]*domain.IdentityProvider{
		"google": {Key: "google", Type: "oidc", Name: "Google", Config: string(cfg), Status: "active"},
	})

	result, err := svc.Begin(context.Background(), "t_test", "google", "/dashboard")
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	u, err := url.Parse(result.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	fixture.capture(result.RedirectURL)
	state := u.Query().Get("state")
	if state == "" || u.Query().Get("code_challenge") == "" || u.Query().Get("nonce") == "" {
		t.Fatalf("missing state/PKCE: %s", result.RedirectURL)
	}

	callbackReq := httptest.NewRequest(http.MethodGet, "/api/v1/federation/google/callback?code=abc&state="+state, nil)
	user, sess, returnURL, err := svc.Callback(context.Background(), "t_test", "google", state, callbackReq, false)
	if err != nil {
		t.Fatalf("Callback: %v", err)
	}
	if user.ID != "u_test" || sess.Session.UserID != "u_test" || returnURL != "/dashboard" {
		t.Fatalf("unexpected result: %+v %+v %s", user, sess, returnURL)
	}
	if _, err := svc.states.Take(context.Background(), "t_test", state); err != ErrStateInvalid {
		t.Fatal("state must be single-use")
	}
}

func TestCASFederationRoundTrip(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/serviceValidate" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("ticket") != "ST-1" {
			http.Error(w, "bad ticket", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>bob</cas:user><cas:attributes><cas:email>bob@example.com</cas:email></cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`))
	}))
	defer server.Close()

	cfg, _ := json.Marshal(domain.IdPConfig{
		JITProvisioning: true, CAS: &domain.CASIdPConfig{BaseURL: server.URL},
	})
	svc := newTestService(t, map[string]*domain.IdentityProvider{
		"cas": {Key: "cas", Type: "cas", Name: "CAS", Config: string(cfg), Status: "active"},
	})
	result, err := svc.Begin(context.Background(), "t_test", "cas", "/")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(result.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	state := u.Query().Get("state")
	if state == "" {
		t.Fatalf("missing state in CAS URL: %s", result.RedirectURL)
	}

	callbackURL := "/api/v1/federation/cas/callback?state=" + state + "&ticket=ST-1"
	callbackReq := httptest.NewRequest(http.MethodGet, callbackURL, nil)
	user, sess, _, err := svc.Callback(context.Background(), "t_test", "cas", state, callbackReq, false)
	if err != nil {
		t.Fatalf("Callback: %v", err)
	}
	if user.ID != "u_test" || sess.Session.UserID != "u_test" {
		t.Fatalf("unexpected result: %+v", user)
	}
}

// TestSafeReturnURL 覆盖 AUTH-15：只做 "/" 前缀判断会让 "/\evil.com" 通过，
// 而浏览器会把反斜杠当分隔符，最终跳到 https://evil.com。
func TestSafeReturnURL(t *testing.T) {
	svc := newTestService(t, nil)
	allowed := []struct{ raw, want string }{
		{"", "/"},
		{"/", "/"},
		{"/dashboard", "/dashboard"},
		{"/dashboard?tab=mfa", "/dashboard?tab=mfa"},
		{"/dashboard?tab=mfa#section", "/dashboard?tab=mfa"},
		{"  /dashboard  ", "/dashboard"},
		{"/a%20b", "/a%20b"},
		{"http://localhost:18080/app?x=1", "/app?x=1"},
		{"http://localhost:18080", "/"},
	}
	for _, tc := range allowed {
		got, err := svc.safeReturnURL(tc.raw)
		if err != nil {
			t.Fatalf("%q should be allowed: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("%q normalized to %q, want %q", tc.raw, got, tc.want)
		}
	}

	rejected := []string{
		// 协议相对与绝对外站
		"//evil.example.com",
		"///evil.example.com",
		"https://evil.example.com",
		"https://localhost:18080.evil.example.com/",
		// scheme 不符（测试 issuer 是 http）
		"https://localhost:18080/dashboard",
		// userinfo 伪装同源
		"http://localhost:18080@evil.example.com/",
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		// AUTH-15 本体：反斜杠与百分号编码绕过
		`/\evil.example.com`,
		`/\/evil.example.com`,
		`\\evil.example.com`,
		"/%5Cevil.example.com",
		"/%2F%2Fevil.example.com",
		// 同源绝对 URL 里的同类编码绕过
		"http://localhost:18080/%5Cevil.example.com",
		"http://localhost:18080//evil.example.com",
		// 控制字符（写 Location 时会被截断/丢弃）
		"/dashboard\r\nSet-Cookie: x=1",
		"/dash\tboard",
		"/dash\x00board",
		// 不是绝对路径
		"dashboard",
		"?return_to=%2Fdashboard",
	}
	for _, raw := range rejected {
		if _, err := svc.safeReturnURL(raw); !errors.Is(err, ErrReturnURLInvalid) {
			t.Fatalf("%q: err=%v, want ErrReturnURLInvalid", raw, err)
		}
	}
}

// TestSafeReturnURLPagesBase 覆盖 R08：分域部署时 pages-web 传绝对回跳地址，
// 只允许部署配置的 pages 源（及路径前缀），并保留绝对地址回到 pages 域；
// 其他源、协议、userinfo 与路径逃逸一律拒绝。
func TestSafeReturnURLPagesBase(t *testing.T) {
	svc := newTestService(t, nil, WithPagesBaseURL("https://pages.company.com/iam"))
	allowed := []struct{ raw, want string }{
		{"https://pages.company.com/iam/login?client_id=console&state=s1", "https://pages.company.com/iam/login?client_id=console&state=s1"},
		{"https://pages.company.com/iam/login?state=s1#frag", "https://pages.company.com/iam/login?state=s1"},
		{"  https://PAGES.company.com/iam/login?state=s1  ", "https://pages.company.com/iam/login?state=s1"},
		// 相对路径保持既有语义：相对 auth-service 源。
		{"/dashboard", "/dashboard"},
		// auth issuer 同源绝对 URL 仍归一化为相对路径。
		{"http://localhost:18080/app?x=1", "/app?x=1"},
	}
	for _, tc := range allowed {
		got, err := svc.safeReturnURL(tc.raw)
		if err != nil {
			t.Fatalf("%q should be allowed: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("%q normalized to %q, want %q", tc.raw, got, tc.want)
		}
	}

	rejected := []string{
		"https://evil.example.com/login",
		"https://pages.company.com.evil.example.com/login",
		"https://pages.company.com@evil.example.com/login",
		"http://pages.company.com/iam/login",
		"https://pages.company.com/other/login",
		"https://pages.company.com/iam-evil/login",
		"https://pages.company.com/iam/%5Cevil.example.com",
		`https://pages.company.com/iam/\evil.example.com`,
		"https://pages.company.com/iam/login\r\nSet-Cookie: x=1",
	}
	for _, raw := range rejected {
		if _, err := svc.safeReturnURL(raw); !errors.Is(err, ErrReturnURLInvalid) {
			t.Fatalf("%q: err=%v, want ErrReturnURLInvalid", raw, err)
		}
	}
}

func TestWithPagesBaseURLRejectsInvalidConfig(t *testing.T) {
	for _, raw := range []string{"", "not-a-url", "javascript:alert(1)", "ftp://pages.company.com", "https://user@pages.company.com"} {
		svc := newTestService(t, nil, WithPagesBaseURL(raw))
		if svc.pagesBase != nil {
			t.Fatalf("%q: invalid pages base must not be trusted", raw)
		}
		if _, err := svc.safeReturnURL("https://pages.company.com/login"); !errors.Is(err, ErrReturnURLInvalid) {
			t.Fatalf("%q: pages URL must be rejected without valid base, got %v", raw, err)
		}
	}
}

func TestSAMLMetadata(t *testing.T) {
	metadata := saml.EntityDescriptor{
		EntityID: "https://idp.example.com",
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol"},
			SingleSignOnServices: []saml.Endpoint{{
				Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/sso",
			}},
		}},
	}
	raw, err := xml.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(domain.IdPConfig{
		SAML: &domain.SAMLIdPConfig{MetadataXML: string(raw), BaseURL: "http://localhost:18080"},
	})
	svc := newTestService(t, map[string]*domain.IdentityProvider{
		"saml": {Key: "saml", Type: "saml", Name: "Company IdP", Config: string(cfg), Status: "active"},
	})
	data, err := svc.Metadata(context.Background(), "t_test", "saml")
	if err != nil {
		t.Fatalf("Metadata: %v", err)
	}
	if !strings.Contains(string(data), "http://localhost:18080/saml/saml/acs") {
		t.Fatalf("unexpected metadata: %s", data)
	}
	result, err := svc.Begin(context.Background(), "t_test", "saml", "/")
	if err != nil {
		t.Fatalf("SAML Begin: %v", err)
	}
	if !strings.HasPrefix(result.RedirectURL, "https://idp.example.com/sso?") {
		t.Fatalf("unexpected redirect: %s", result.RedirectURL)
	}
}

// TestSAMLMetadataUsesServiceIssuer 守护 AUTH-32：租户未配置 base_url 时，SP 基址
// 必须来自本部署 issuer，而不是回落到 http://localhost:18080——后者会把元数据
// 与 ACS 发布成只有开发机可达的地址。
func TestSAMLMetadataUsesServiceIssuer(t *testing.T) {
	cfg, _ := json.Marshal(domain.IdPConfig{
		SAML: &domain.SAMLIdPConfig{MetadataXML: testSAMLMetadataXML(t)},
	})
	samlProvider, err := NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(
		&fakeProviderStore{providers: map[string]*domain.IdentityProvider{
			"saml": {Key: "saml", Type: "saml", Name: "Company IdP", Config: string(cfg), Status: "active"},
		}}, NewMemoryStateStore(),
		&fakeResolver{user: &domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}},
		sessionissue.NewStub(sso.NewMemoryStore()), "https://auth.example.com", samlProvider,
		completiontest.ForUser(&domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}, tenantadmission.NewStubAdmission()),
	)

	data, err := svc.Metadata(context.Background(), "t_test", "saml")
	if err != nil {
		t.Fatalf("Metadata: %v", err)
	}
	if !strings.Contains(string(data), "https://auth.example.com/saml/saml/acs") {
		t.Fatalf("metadata must use the service issuer: %s", data)
	}
	if strings.Contains(string(data), "localhost") {
		t.Fatalf("metadata must not fall back to localhost: %s", data)
	}
}

// TestSAMLRequiresBaseURLOrIssuer：base_url 与 issuer 都缺失时必须报错，
// 不能凭空发布一个 localhost 的 SP 地址。
func TestSAMLRequiresBaseURLOrIssuer(t *testing.T) {
	cfg, _ := json.Marshal(domain.IdPConfig{
		SAML: &domain.SAMLIdPConfig{MetadataXML: testSAMLMetadataXML(t)},
	})
	samlProvider, err := NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(
		&fakeProviderStore{providers: map[string]*domain.IdentityProvider{
			"saml": {Key: "saml", Type: "saml", Name: "Company IdP", Config: string(cfg), Status: "active"},
		}}, NewMemoryStateStore(),
		&fakeResolver{user: &domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}},
		sessionissue.NewStub(sso.NewMemoryStore()), "", samlProvider,
		completiontest.ForUser(&domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}, tenantadmission.NewStubAdmission()),
	)

	if _, err := svc.Metadata(context.Background(), "t_test", "saml"); err == nil {
		t.Fatal("missing base_url and issuer must not produce SP metadata")
	}
}

func testSAMLMetadataXML(t *testing.T) string {
	t.Helper()
	metadata := saml.EntityDescriptor{
		EntityID: "https://idp.example.com",
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol"},
			SingleSignOnServices: []saml.Endpoint{{
				Binding: saml.HTTPRedirectBinding, Location: "https://idp.example.com/sso",
			}},
		}},
	}
	raw, err := xml.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestUnsupportedAndMissingProviders(t *testing.T) {
	svc := newTestService(t, nil)
	if _, err := svc.Begin(context.Background(), "t_test", "missing", "/"); err != ErrProviderNotFound {
		t.Fatalf("expected ErrProviderNotFound, got %v", err)
	}
	cfg, _ := json.Marshal(domain.IdPConfig{LDAP: &domain.LDAPIdPConfig{}})
	svc = newTestService(t, map[string]*domain.IdentityProvider{
		"unknown": {Key: "unknown", Type: "other", Config: string(cfg), Status: "active"},
	})
	if _, err := svc.Begin(context.Background(), "t_test", "unknown", "/"); err == nil || !strings.Contains(fmt.Sprint(err), "unsupported") {
		t.Fatalf("expected unsupported error, got %v", err)
	}
}

func TestLDAPDirectAuthenticationUsesCurrentCompletionPolicy(t *testing.T) {
	for _, required := range []bool{false, true} {
		cfg := domain.DefaultTenantConfig()
		cfg.Auth.RequireMFA = required
		admission := tenantadmission.NewStubAdmission()
		admission.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
		issuer, err := sessionissue.New(admission, sso.NewMemoryStore())
		if err != nil {
			t.Fatal(err)
		}
		user := &domain.User{ID: "u_test", TenantID: "t_test", Status: domain.AccountActive, CredentialVersion: 1}
		svc := NewService(&fakeProviderStore{providers: map[string]*domain.IdentityProvider{"ldap": {Key: "ldap", Type: "ldap", Status: "active", Config: "{}"}}}, NewMemoryStateStore(), &fakeResolver{user: user}, issuer, "http://localhost:18080", nil, completiontest.ForUser(user, admission))
		svc.adapters["ldap"] = &recordingAdapter{}
		_, issued, err := svc.PasswordLogin(context.Background(), "t_test", "ldap", httptest.NewRequest(http.MethodPost, "/login", nil), false)
		if required {
			if api, ok := err.(*response.APIError); !ok || api.HTTPStatus != 401 || issued.Session != nil {
				t.Fatalf("LDAP bypassed policy: %+v %v", issued, err)
			}
		} else if err != nil || issued.Session == nil || !issued.Session.AuthContext().Has(authn.MethodFederated) {
			t.Fatalf("LDAP lost actual evidence: %+v %v", issued, err)
		}
	}
}
