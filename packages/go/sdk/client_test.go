package sdk_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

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

// newSigningProvider 起一个带 JWKS 的 provider，并统计 JWKS 被拉取的次数。
func newSigningProvider(t *testing.T) (srv *httptest.Server, key *rsa.PrivateKey, kid string, jwksCalls *int32) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid = "test-signing-key"
	jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.RS256), Use: "sig",
	}}}
	calls := new(int32)

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		host := "http://" + r.Host
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                host,
			"authorization_endpoint":                host + "/oauth2/authorize",
			"token_endpoint":                        host + "/oauth2/token",
			"jwks_uri":                              host + "/oauth2/jwks",
			"userinfo_endpoint":                     host + "/oauth2/userinfo",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/oauth2/jwks", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(calls, 1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwks)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, key, kid, calls
}

// signIDToken 用 provider 的私钥签一个最小可用的 ID Token。
func signIDToken(t *testing.T, key *rsa.PrivateKey, kid, issuer, nonce string) string {
	t.Helper()
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid),
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss":   issuer,
		"aud":   "app1",
		"sub":   "user-1",
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
		"nonce": nonce,
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifyIDTokenReusesJWKSCache(t *testing.T) {
	srv, key, kid, jwksCalls := newSigningProvider(t)

	c, err := sdk.New(context.Background(), sdk.Config{Issuer: srv.URL, ClientID: "app1"})
	if err != nil {
		t.Fatal(err)
	}
	token := signIDToken(t, key, kid, srv.URL, "nonce-1")

	// New 只做 discovery，JWKS 在首次校验时才拉取。
	if got := atomic.LoadInt32(jwksCalls); got != 0 {
		t.Fatalf("jwks fetched %d times before first verification", got)
	}

	for i := 0; i < 3; i++ {
		if err := c.VerifyIDToken(context.Background(), token, "nonce-1"); err != nil {
			t.Fatalf("verification %d: %v", i, err)
		}
	}
	if got := atomic.LoadInt32(jwksCalls); got != 1 {
		t.Fatalf("jwks fetched %d times across 3 verifications, want 1 (cache disabled?)", got)
	}

	// 复用的缓存仍要执行 nonce 校验。
	if err := c.VerifyIDToken(context.Background(), token, "wrong-nonce"); err == nil {
		t.Fatal("wrong nonce must be rejected")
	}
	if got := atomic.LoadInt32(jwksCalls); got != 1 {
		t.Fatalf("jwks fetched %d times after nonce failure, want 1", got)
	}
}
