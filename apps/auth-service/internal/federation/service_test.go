package federation

import (
	"context"
	"encoding/json"
	"encoding/xml"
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

func newTestService(t *testing.T, providers map[string]*domain.IdentityProvider) *Service {
	t.Helper()
	samlProvider, err := NewSAMLProvider(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return NewService(
		&fakeProviderStore{providers: providers}, NewMemoryStateStore(),
		&fakeResolver{user: &domain.User{ID: "u_test", Status: "active", CredentialVersion: 1}},
		sessionissue.NewStub(sso.NewMemoryStore()), "http://localhost:18080", samlProvider,
	)
}

func TestOIDCFederationRoundTrip(t *testing.T) {
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize",
				"token_endpoint": server.URL + "/token", "userinfo_endpoint": server.URL + "/userinfo",
				"jwks_uri": server.URL + "/jwks", "response_types_supported": []string{"code"},
				"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"},
			})
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"token-1","token_type":"Bearer","expires_in":3600}`))
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer token-1" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"sub":"ext-1","email":"alice@example.com","name":"Alice","groups":["dev"]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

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
	state := u.Query().Get("state")
	if state == "" || u.Query().Get("code_challenge") == "" {
		t.Fatalf("missing state/PKCE: %s", result.RedirectURL)
	}

	callbackReq := httptest.NewRequest(http.MethodGet, "/api/v1/federation/google/callback?code=abc&state="+state, nil)
	user, sess, returnURL, err := svc.Callback(context.Background(), "t_test", "google", state, callbackReq)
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
	user, sess, _, err := svc.Callback(context.Background(), "t_test", "cas", state, callbackReq)
	if err != nil {
		t.Fatalf("Callback: %v", err)
	}
	if user.ID != "u_test" || sess.Session.UserID != "u_test" {
		t.Fatalf("unexpected result: %+v", user)
	}
}

func TestSafeReturnURL(t *testing.T) {
	svc := newTestService(t, nil)
	for _, raw := range []string{"/dashboard", "http://localhost:18080/app?x=1"} {
		if _, err := svc.safeReturnURL(raw); err != nil {
			t.Fatalf("%s should be allowed: %v", raw, err)
		}
	}
	for _, raw := range []string{"//evil.example.com", "https://evil.example.com", "javascript:alert(1)"} {
		if _, err := svc.safeReturnURL(raw); err == nil {
			t.Fatalf("%s should be rejected", raw)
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
