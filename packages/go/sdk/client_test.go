package sdk_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/sdk"
)

func newMockProvider(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		host := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                host,
			"authorization_endpoint":                host + "/oauth2/authorize",
			"token_endpoint":                        host + "/oauth2/token",
			"jwks_uri":                              host + "/oauth2/jwks",
			"userinfo_endpoint":                     host + "/oauth2/userinfo",
			"pushed_authorization_request_endpoint": host + "/oauth2/par",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/oauth2/par", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"request_uri": "urn:ietf:params:oauth:request_uri:par-1", "expires_in": 60,
			"received_state": r.Form.Get("state"),
		})
	})
	mux.HandleFunc("/oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		grant := r.Form.Get("grant_type")
		w.Header().Set("Content-Type", "application/json")
		if grant == "authorization_code" || grant == "refresh_token" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "new_access_token", "token_type": "Bearer",
				"expires_in": 900, "refresh_token": "new_refresh_token",
			})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unsupported_grant_type"})
	})
	return httptest.NewServer(mux)
}

func TestNewDiscovery(t *testing.T) {
	srv := newMockProvider(t)
	defer srv.Close()

	c, err := sdk.New(context.Background(), sdk.Config{Issuer: srv.URL, ClientID: "app1"})
	if err != nil {
		t.Fatal(err)
	}
	d := c.Discovery()
	if d.Issuer != srv.URL {
		t.Fatalf("issuer = %q", d.Issuer)
	}
	if !strings.HasSuffix(d.TokenEndpoint, "/oauth2/token") {
		t.Fatalf("token endpoint = %q", d.TokenEndpoint)
	}
}

func TestAuthCodeURL(t *testing.T) {
	srv := newMockProvider(t)
	defer srv.Close()

	c, _ := sdk.New(context.Background(), sdk.Config{
		Issuer: srv.URL, ClientID: "app1", RedirectURI: "http://localhost/cb",
	})
	u := c.AuthCodeURL("state123", "challenge456")
	if !strings.Contains(u, "client_id=app1") || !strings.Contains(u, "state=state123") {
		t.Fatalf("auth url = %q", u)
	}
	if !strings.Contains(u, "code_challenge=challenge456") || !strings.Contains(u, "S256") {
		t.Fatalf("PKCE missing: %q", u)
	}
}

func TestAuthCodeURLPushed(t *testing.T) {
	srv := newMockProvider(t)
	defer srv.Close()

	c, err := sdk.New(context.Background(), sdk.Config{
		Issuer: srv.URL, ClientID: "app1", RedirectURI: "http://localhost/cb",
	})
	if err != nil {
		t.Fatal(err)
	}
	u, err := c.AuthCodeURLPushed(context.Background(), "state123", "challenge456")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(u)
	if err != nil {
		t.Fatal(err)
	}
	q := parsed.Query()
	if q.Get("request_uri") != "urn:ietf:params:oauth:request_uri:par-1" || q.Get("client_id") != "app1" {
		t.Fatalf("authorize url = %q", u)
	}
	// 授权参数不得出现在 authorize URL 上。
	for _, key := range []string{"state", "scope", "code_challenge", "redirect_uri"} {
		if q.Has(key) {
			t.Fatalf("%s must not appear on the authorize URL: %q", key, u)
		}
	}
}

func TestExchangeAndRefresh(t *testing.T) {
	srv := newMockProvider(t)
	defer srv.Close()

	c, _ := sdk.New(context.Background(), sdk.Config{
		Issuer: srv.URL, ClientID: "app1", ClientSecret: "secret", RedirectURI: "http://localhost/cb",
	})
	tokens, err := c.Exchange(context.Background(), "code123", "verifier")
	if err != nil {
		t.Fatal(err)
	}
	if tokens.AccessToken != "new_access_token" || tokens.TokenType != "Bearer" {
		t.Fatalf("tokens = %+v", tokens)
	}

	rotated, err := c.Refresh(context.Background(), "old_refresh")
	if err != nil {
		t.Fatal(err)
	}
	if rotated.RefreshToken != "new_refresh_token" {
		t.Fatalf("refresh = %+v", rotated)
	}
}

func TestNewRequiresConfig(t *testing.T) {
	if _, err := sdk.New(context.Background(), sdk.Config{}); err == nil {
		t.Fatal("missing issuer/client_id should fail")
	}
}
