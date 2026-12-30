package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
)

type r08Env struct {
	router   http.Handler
	service  *federation.Service
	sessions *sso.MemoryStore
	idp      *httptest.Server
}

func newR08Env(t *testing.T, pagesBase string) *r08Env {
	t.Helper()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/serviceValidate" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<cas:serviceResponse xmlns:cas="http://www.yale.edu/tp/cas"><cas:authenticationSuccess><cas:user>external</cas:user><cas:attributes><cas:email>external@example.com</cas:email></cas:attributes></cas:authenticationSuccess></cas:serviceResponse>`))
	}))
	t.Cleanup(idp.Close)

	raw, _ := json.Marshal(domain.IdPConfig{CAS: &domain.CASIdPConfig{BaseURL: idp.URL}})
	providers := &fakeFederationProviders{providers: map[string]*domain.IdentityProvider{
		"cas": {Key: "cas", Type: "cas", Name: "Campus CAS", Status: "active", Config: string(raw)},
	}}
	sessions := sso.NewMemoryStore()
	adm := tenantadmission.NewStubAdmission()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	user := &domain.User{ID: "u_federated", TenantID: "t_test", Status: domain.AccountActive, CredentialVersion: 1}
	service := federation.NewService(
		providers, federation.NewMemoryStateStore(), fakeFederationResolver{}, issuer,
		"https://auth.example.com", nil,
		completiontest.ForUser(user, adm),
		federation.WithPagesBaseURL(pagesBase),
	)
	router := handler.NewFederationRouter(handler.FederationRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{}),
		Service: service,
		Subjects: handler.NewSubjectResolver(sessions, nil),
		Limiter: ratelimit.NewNoop(),
	})
	return &r08Env{router: router, service: service, sessions: sessions, idp: idp}
}

func (e *r08Env) begin(t *testing.T, returnTo string) string {
	t.Helper()
	begin, err := e.service.Begin(context.Background(), "t_test", "cas", returnTo)
	if err != nil {
		t.Fatalf("Begin(%q): %v", returnTo, err)
	}
	u, err := url.Parse(begin.RedirectURL)
	if err != nil {
		t.Fatal(err)
	}
	serviceURL, err := url.Parse(u.Query().Get("service"))
	if err != nil {
		t.Fatal(err)
	}
	state := serviceURL.Query().Get("state")
	if state == "" {
		t.Fatalf("missing state in service URL %q", serviceURL.String())
	}
	return state
}

// TestR08FederationCallbackReturnsToPagesWithContinuation 覆盖 R08：
// 分域部署下回调必须回到 pages 绝对地址（而不是 auth 域相对路径），并追加
// 一次性继续授权标记；握手 query 完整保留、fragment 被丢弃。
func TestR08FederationCallbackReturnsToPagesWithContinuation(t *testing.T) {
	env := newR08Env(t, "https://pages.company.com")
	returnTo := "https://pages.company.com/login?tenant_id=t_test&client_id=console&redirect_uri=" +
		url.QueryEscape("https://rp.example.com/cb") +
		"&state=rp-state&nonce=rp-nonce&code_challenge=challenge-1&code_challenge_method=S256#drop"
	state := env.begin(t, returnTo)

	req := httptest.NewRequest(http.MethodGet,
		"/t/t_test/api/v1/federation/cas/callback?ticket=ST-1&state="+url.QueryEscape(state), nil)
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	got, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse Location %q: %v", location, err)
	}
	if got.Scheme != "https" || got.Host != "pages.company.com" || got.Path != "/login" {
		t.Fatalf("must redirect to pages origin, got %q", location)
	}
	q := got.Query()
	if q.Get("federation_callback") != "1" {
		t.Fatalf("missing continuation marker: %q", location)
	}
	for key, want := range map[string]string{
		"tenant_id": "t_test", "client_id": "console",
		"redirect_uri": "https://rp.example.com/cb", "state": "rp-state",
		"nonce": "rp-nonce", "code_challenge": "challenge-1", "code_challenge_method": "S256",
	} {
		if q.Get(key) != want {
			t.Fatalf("%s = %q, want %q (Location=%s)", key, q.Get(key), want, location)
		}
	}
	if got.Fragment != "" {
		t.Fatalf("fragment must be dropped, got %q", got.Fragment)
	}
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("successful federation login must set the SSO cookie")
	}
}

// JSON 调用方保持原 return_to（不追加浏览器继续授权标记）。
func TestR08FederationCallbackJSONReturnToUnchanged(t *testing.T) {
	env := newR08Env(t, "https://pages.company.com")
	returnTo := "https://pages.company.com/login?client_id=console&state=rp-state"
	state := env.begin(t, returnTo)

	req := httptest.NewRequest(http.MethodGet,
		"/t/t_test/api/v1/federation/cas/callback?ticket=ST-1&format=json&state="+url.QueryEscape(state), nil)
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var body struct {
		Data struct {
			ReturnTo string `json:"return_to"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Data.ReturnTo != returnTo {
		t.Fatalf("return_to = %q, want %q", body.Data.ReturnTo, returnTo)
	}
	if strings.Contains(w.Body.String(), "federation_callback") {
		t.Fatalf("JSON response must not add browser continuation marker: %s", w.Body.String())
	}
}

// SAML ACS 登录同样回到 pages 绝对地址并带继续授权标记。
func TestR08SAMLACSUsesPagesContinuation(t *testing.T) {
	env := newR08Env(t, "https://pages.company.com")
	returnTo := "https://pages.company.com/login?client_id=console&state=rp-state&nonce=rp-nonce&code_challenge=ch-1"
	state := env.begin(t, returnTo)

	form := url.Values{"RelayState": {state}}
	req := httptest.NewRequest(http.MethodPost,
		"/t/t_test/saml/cas/acs?ticket=ST-1&state="+url.QueryEscape(state),
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	w := httptest.NewRecorder()
	env.router.ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	got, err := url.Parse(location)
	if err != nil {
		t.Fatal(err)
	}
	if got.Scheme != "https" || got.Host != "pages.company.com" || got.Path != "/login" {
		t.Fatalf("must redirect to pages origin, got %q", location)
	}
	if got.Query().Get("federation_callback") != "1" || got.Query().Get("state") != "rp-state" {
		t.Fatalf("unexpected Location %q", location)
	}
	if len(w.Result().Cookies()) == 0 {
		t.Fatal("successful SAML login must set the SSO cookie")
	}
}

// 未配置合法 pages 基址时，pages 域绝对 return_to 必须按开放重定向拒绝为 400。
func TestR08PagesReturnRejectedWithoutTrustedBase(t *testing.T) {
	env := newR08Env(t, "")
	if _, err := env.service.Begin(context.Background(), "t_test", "cas", "https://pages.company.com/login?state=s"); err == nil {
		t.Fatal("pages absolute return_to must be rejected without PAGES_BASE_URL")
	}
}
