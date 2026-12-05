package federation

import (
	"context"
	"encoding/json"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/domain"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"
)

type c1OIDCFixture struct {
	server                          *httptest.Server
	keys                            *oidc.KeyManager
	nonce, challenge, overrideNonce atomic.Value
	omitID                          atomic.Bool
	client, secret, subject, access string
	info                            map[string]any
}

func newC1OIDCFixture(t *testing.T, client, secret, subject, access string, info map[string]any) *c1OIDCFixture {
	t.Helper()
	f := &c1OIDCFixture{client: client, secret: secret, subject: subject, access: access, info: info}
	f.nonce.Store("")
	f.challenge.Store("")
	f.overrideNonce.Store("")
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.keys = oidc.NewKeyManager("http://"+f.server.Listener.Addr().String(), oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := f.keys.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	f.server.Start()
	t.Cleanup(f.server.Close)
	return f
}
func (f *c1OIDCFixture) capture(raw string) {
	u, _ := url.Parse(raw)
	f.nonce.Store(u.Query().Get("nonce"))
	f.challenge.Store(u.Query().Get("code_challenge"))
}
func (f *c1OIDCFixture) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": f.server.URL, "authorization_endpoint": f.server.URL + "/authorize", "token_endpoint": f.server.URL + "/token", "userinfo_endpoint": f.server.URL + "/userinfo", "jwks_uri": f.server.URL + "/jwks", "response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}})
	case "/jwks":
		raw, err := f.keys.JWKS("")
		if err != nil {
			http.Error(w, "keys unavailable", 500)
			return
		}
		_, _ = w.Write(raw)
	case "/token":
		_ = r.ParseForm()
		if !oidc.VerifyPKCE(r.PostForm.Get("code_verifier"), f.challenge.Load().(string)) {
			http.Error(w, "invalid PKCE", 400)
			return
		}
		if f.secret != "" {
			id, secret, ok := r.BasicAuth()
			if !ok || id != f.client || secret != f.secret {
				http.Error(w, "invalid client", 401)
				return
			}
		}
		nonce := f.nonce.Load().(string)
		if override := f.overrideNonce.Load().(string); override != "" {
			nonce = override
		}
		tokens := map[string]any{"access_token": f.access, "token_type": "Bearer", "expires_in": 3600}
		if !f.omitID.Load() {
			token, err := f.keys.Sign(oidc.TokenClaims{Purpose: "id", Subject: f.subject, Audience: f.client, Nonce: nonce}, time.Hour)
			if err != nil {
				http.Error(w, "signing failed", 500)
				return
			}
			tokens["id_token"] = token
		}
		_ = json.NewEncoder(w).Encode(tokens)
	case "/userinfo":
		if r.Header.Get("Authorization") != "Bearer "+f.access {
			http.Error(w, "invalid bearer", 401)
			return
		}
		_ = json.NewEncoder(w).Encode(f.info)
	default:
		http.NotFound(w, r)
	}
}

func TestC1FederatedOIDCRejectsWrongNonceMissingIDAndSubjectMismatch(t *testing.T) {
	for _, kind := range []string{"wrong_nonce", "missing_id", "wrong_subject"} {
		t.Run(kind, func(t *testing.T) {
			info := map[string]any{"sub": "subject"}
			if kind == "wrong_subject" {
				info["sub"] = "other"
			}
			f := newC1OIDCFixture(t, "client", "secret", "subject", "access", info)
			if kind == "wrong_nonce" {
				f.overrideNonce.Store("wrong")
			}
			if kind == "missing_id" {
				f.omitID.Store(true)
			}
			p := OIDCProvider{}
			cfg := domain.IdPConfig{OIDC: &domain.OIDCIdPConfig{Issuer: f.server.URL, ClientID: "client", ClientSecret: "secret"}}
			data := StateData{}
			begin, err := p.Begin(context.Background(), nil, cfg, "http://localhost/callback", "state", &data)
			if err != nil {
				t.Fatal(err)
			}
			f.capture(begin.RedirectURL)
			if data.Nonce == "" || f.nonce.Load().(string) != data.Nonce {
				t.Fatal("default-scope authorize lost nonce")
			}
			req := httptest.NewRequest("GET", "http://localhost/callback?code=code&state=state", nil)
			if _, err := p.Authenticate(context.Background(), nil, cfg, "http://localhost/callback", req, data); err == nil {
				t.Fatalf("accepted %s", kind)
			}
		})
	}
}
