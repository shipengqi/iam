package oauthauthorization_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	"github.com/iam-platform/iam/apps/auth-service/internal/oauthauthorization"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type clients struct{ client *oidc.Client }

func (c clients) GetByClientID(_ context.Context, tenant, id string) (*oidc.Client, error) {
	if tenant != c.client.TenantID || id != c.client.ClientID {
		return nil, oidc.ErrClientNotFound
	}
	copy := *c.client
	return &copy, nil
}

type permissions struct{ err error }

func (p *permissions) PermissionsFor(context.Context, string, string) ([]string, error) {
	return []string{"orders:read"}, p.err
}

type fixture struct {
	module    *oauthauthorization.Module
	admission *tenantadmission.StubAdmission
	cfg       domain.TenantConfig
	user      *domain.User
	client    *oidc.Client
	txns      authtxn.Store
	sessions  sso.Store
	index     sso.ClientIndex
	consents  *consent.Service
	flow      *oidc.Flow
	now       time.Time
	perms     *permissions
	session   *sso.Session
	verifier  string
}

func setup(t *testing.T, withSession bool) *fixture {
	t.Helper()
	f := &fixture{cfg: domain.DefaultTenantConfig(), now: time.Now().UTC(), user: &domain.User{ID: "u", TenantID: "t", Status: domain.AccountActive, CredentialVersion: 1}}
	f.cfg.Auth.ConsentRequired = true
	f.admission = tenantadmission.NewStubAdmission()
	f.admission.SetAdmitted(tenantadmission.NewAdmission(f.cfg, "", 1))
	f.client = &oidc.Client{TenantID: "t", ClientID: "rp", Status: "active", Name: "Example", ClientType: "public", TokenEndpointAuthMethod: "none", RedirectURIs: []string{"https://rp.example/cb"}, GrantTypes: []string{"authorization_code", "refresh_token"}, Scopes: []string{"openid", "profile", "orders:read", "orders:write"}, ResourceAudiences: []string{oidc.UserinfoAudience}}
	reader := clients{f.client}
	keys := oidc.NewKeyManager("https://auth.example", oidc.NewTestGate(nil, reader, nil, ""))
	if _, err := keys.GenerateKey("t"); err != nil {
		t.Fatal(err)
	}
	f.flow = oidc.NewFlow(oidc.NewMemoryCodeStore(), oidc.NewMemoryRefreshStore(), keys, f.admission, reader)
	f.txns = authtxn.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
	f.sessions = sso.NewMemoryStore()
	f.index = sso.NewMemoryClientIndex()
	f.consents = consent.New(&consent.MemoryStore{})
	f.perms = &permissions{}
	f.module = oauthauthorization.New(oauthauthorization.Deps{Flow: f.flow, Clients: reader, Admission: f.admission, Completion: completiontest.ForUser(f.user, f.admission), Sessions: f.sessions, Transactions: f.txns, SessionClients: f.index, Consents: f.consents, Pushed: parstore.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)), Permissions: f.perms, ConsentBase: "https://pages.example", Now: func() time.Time { return f.now }})
	f.verifier, _ = oidc.GenerateCodeVerifier()
	if withSession {
		ctx := authn.WithContext(context.Background(), authn.NewContext("t", "u", 1, f.now, authn.MethodPassword))
		var err error
		f.session, err = f.sessions.Create(domain.WithCredentialVersion(ctx, 1), "t", "u", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
	}
	return f
}
func (f *fixture) params() url.Values {
	return url.Values{"client_id": {"rp"}, "redirect_uri": {"https://rp.example/cb"}, "response_type": {"code"}, "scope": {"openid profile orders:read orders:write"}, "state": {"a&中文#"}, "nonce": {"n"}, "code_challenge": {oidc.CodeChallenge(f.verifier)}, "code_challenge_method": {"S256"}}
}
func (f *fixture) pause(t *testing.T, params url.Values) string {
	t.Helper()
	pushed, err := f.module.Push(context.Background(), oauthauthorization.PARInput{TenantID: "t", ClientID: "rp", Method: "none", Params: params})
	if err != nil {
		t.Fatal(err)
	}
	session := ""
	if f.session != nil {
		session = f.session.ID
	}
	result, err := f.module.Authorize(context.Background(), oauthauthorization.AuthorizationInput{Params: url.Values{"client_id": {"rp"}, "request_uri": {pushed.RequestURI}}, SessionToken: session})
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(result.RedirectURL)
	if target.Path != "/consent" {
		t.Fatalf("expected consent pause: %s", result.RedirectURL)
	}
	token := target.Query().Get("token")
	if token == "" {
		t.Fatalf("missing consent transaction: %s", result.RedirectURL)
	}
	return token
}
func (f *fixture) decide(token string) (oauthauthorization.Result, error) {
	session := ""
	if f.session != nil {
		session = f.session.ID
	}
	return f.module.Decide(context.Background(), oauthauthorization.ConsentInput{Token: token, Approved: true, Scopes: "openid profile orders:read orders:write", SessionToken: session})
}
func (f *fixture) noGrant(t *testing.T) {
	t.Helper()
	if _, err := f.consents.Active(context.Background(), "t", "u", "rp"); !errors.Is(err, consent.ErrNoGrant) {
		t.Fatalf("rejected decision left grant: %v", err)
	}
}
func requireLogin(t *testing.T, result oauthauthorization.Result, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(result.RedirectURL)
	if target.Query().Get("error") != "login_required" || target.Query().Get("code") != "" || target.Query().Get("state") != "a&中文#" {
		t.Fatalf("invalid callback: %s", result.RedirectURL)
	}
}

func TestConsentResumeRechecksCurrentAssurance(t *testing.T) {
	f := setup(t, true)
	token := f.pause(t, f.params())
	f.cfg.Auth.RequireMFA = true
	f.admission.SetAdmitted(tenantadmission.NewAdmission(f.cfg, "", 2))
	result, err := f.decide(token)
	requireLogin(t, result, err)
	f.noGrant(t)
	if _, err := f.decide(token); err == nil {
		t.Fatal("consumed transaction was replayed")
	}
}
func TestConsentResumePreservesStepUpAndOriginalAuthTime(t *testing.T) {
	f := setup(t, true)
	params := f.params()
	params.Set("max_age", "60")
	token := f.pause(t, params)
	txn, err := f.txns.Inspect(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if txn.Requirements.Get("max_age") != "60" || !txn.Subject.AuthTime.Equal(f.session.AuthTime) || txn.Fresh || txn.SessionHandle != f.session.Handle {
		t.Fatalf("pause lost original facts: %+v", txn)
	}
	f.now = f.now.Add(2 * time.Minute)
	result, err := f.decide(token)
	requireLogin(t, result, err)
	f.noGrant(t)
}
func TestConsentResumeRejectsCurrentAccountAndClientChanges(t *testing.T) {
	for _, scenario := range []string{"generation", "disabled", "client", "redirect", "session"} {
		t.Run(scenario, func(t *testing.T) {
			f := setup(t, true)
			token := f.pause(t, f.params())
			switch scenario {
			case "generation":
				f.user.CredentialVersion++
			case "disabled":
				f.user.Status = "disabled"
			case "client":
				f.client.Status = "disabled"
			case "redirect":
				f.client.RedirectURIs = nil
			case "session":
				if err := f.sessions.DeleteByHandle(context.Background(), "t", f.session.Handle); err != nil {
					t.Fatal(err)
				}
			}
			result, err := f.decide(token)
			if err == nil {
				target, _ := url.Parse(result.RedirectURL)
				if target.Query().Get("error") == "" || target.Query().Get("code") != "" {
					t.Fatalf("obsolete evidence issued code: %s", result.RedirectURL)
				}
			}
			f.noGrant(t)
		})
	}
}
func TestConsentResumeInfrastructureFailureDoesNotWriteGrant(t *testing.T) {
	f := setup(t, true)
	token := f.pause(t, f.params())
	f.admission.SetErr(response.NewAPIError(response.CodeStateUnavailable, "policy unavailable", nil))
	if _, err := f.decide(token); err == nil {
		t.Fatal("unreadable policy allowed consent")
	}
	f.noGrant(t)
}
func TestPARConsentScopeAndSessionBindingWithoutHTTP(t *testing.T) {
	f := setup(t, true)
	token := f.pause(t, f.params())
	challenge, err := f.module.Challenge(context.Background(), token, f.session.ID)
	if err != nil {
		t.Fatal(err)
	}
	if challenge.ClientName != "Example" || len(challenge.Scopes) != 4 {
		t.Fatalf("challenge: %+v", challenge)
	}
	result, err := f.decide(token)
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(result.RedirectURL)
	code := target.Query().Get("code")
	if code == "" || target.Query().Get("state") != "a&中文#" {
		t.Fatalf("callback: %s", result.RedirectURL)
	}
	tokens, err := f.flow.Exchange(oidc.WithClientAuthentication(context.Background(), "t", "rp", "none", ""), code, f.verifier, "rp", "https://rp.example/cb")
	if err != nil {
		t.Fatal(err)
	}
	if tokens.Scope != "openid profile orders:read" {
		t.Fatalf("scope was not narrowed: %s", tokens.Scope)
	}
	bound, err := f.index.ClientsForSession(context.Background(), "t", f.session.Handle)
	if err != nil || len(bound) != 1 || bound[0] != "rp" {
		t.Fatalf("session clients: %v, %v", bound, err)
	}
}
func TestNonSSOConsentResumeWithFreshTransaction(t *testing.T) {
	f := setup(t, false)
	f.cfg.Auth.SSOEnabled = false
	f.admission.SetAdmitted(tenantadmission.NewAdmission(f.cfg, "", 2))
	params := f.params()
	params.Set("prompt", "login")
	token, err := f.txns.Issue(context.Background(), authtxn.Transaction{Subject: authn.NewContext("t", "u", 1, f.now, authn.MethodPassword), Binding: authtxn.Binding{ClientID: "rp", RedirectURI: "https://rp.example/cb", ResponseType: "code", Scope: params.Get("scope"), State: params.Get("state"), Nonce: "n", CodeChallenge: params.Get("code_challenge"), CodeChallengeMethod: "S256", Resource: oidc.UserinfoAudience}})
	if err != nil {
		t.Fatal(err)
	}
	params.Set("txn", token)
	params.Set("tenant_id", "t")
	result, err := f.module.Authorize(context.Background(), oauthauthorization.AuthorizationInput{Params: params})
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(result.RedirectURL)
	consentToken := target.Query().Get("token")
	txn, err := f.txns.Inspect(context.Background(), consentToken)
	if err != nil || !txn.Fresh {
		t.Fatalf("fresh authentication lost: %+v, %v", txn, err)
	}
	result, err = f.decide(consentToken)
	if err != nil {
		t.Fatal(err)
	}
	target, _ = url.Parse(result.RedirectURL)
	if target.Query().Get("code") == "" {
		t.Fatalf("callback: %s", result.RedirectURL)
	}
	sessions, err := f.sessions.ListByUser(context.Background(), "t", "u")
	if err != nil || len(sessions) != 0 {
		t.Fatalf("SSO-disabled consent created reusable session: %v", err)
	}
}

func TestConsentPauseCannotBecomeFreshAuthentication(t *testing.T) {
	f := setup(t, true)
	token := f.pause(t, f.params())
	params := f.params()
	params.Set("tenant_id", "t")
	params.Set("txn", token)
	params.Set("resource", oidc.UserinfoAudience)
	params.Set("prompt", "login")
	result, err := f.module.Authorize(context.Background(), oauthauthorization.AuthorizationInput{Params: params})
	if err == nil || result.RedirectURL != "" {
		t.Fatalf("consent pause became fresh evidence: %+v, %v", result, err)
	}
	f.noGrant(t)
}

func TestConsentChallengeRejectsRevokedOriginalSession(t *testing.T) {
	f := setup(t, true)
	token := f.pause(t, f.params())
	if err := f.sessions.DeleteByHandle(context.Background(), "t", f.session.Handle); err != nil {
		t.Fatal(err)
	}
	_, err := f.module.Challenge(context.Background(), token, f.session.ID)
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeUnauthorized {
		t.Fatalf("revoked session challenge: %v", err)
	}
	f.noGrant(t)
}
