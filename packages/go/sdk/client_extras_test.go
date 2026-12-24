package sdk_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/sdk"
)

func TestSDKCustomScopeRefreshRequestIDRevokeClientCredentialsAndDPoP(t *testing.T) {
	signer, err := sdk.NewDPoPSigner(nil)
	if err != nil {
		t.Fatal(err)
	}
	if signer.Thumbprint() == "" {
		t.Fatal("empty thumbprint")
	}

	var gotGrant, gotScope, gotResource, gotReqID, gotDPoP, gotRevokedToken string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 srv.URL,
				"authorization_endpoint": srv.URL + "/oauth2/authorize",
				"token_endpoint":         srv.URL + "/oauth2/token",
				"jwks_uri":               srv.URL + "/oauth2/jwks",
				"revocation_endpoint":    srv.URL + "/oauth2/revoke",
			})
		case "/oauth2/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{}})
		case "/oauth2/token":
			_ = r.ParseForm()
			gotGrant = r.PostForm.Get("grant_type")
			gotScope = r.PostForm.Get("scope")
			gotResource = r.PostForm.Get("resource")
			gotReqID = r.PostForm.Get("request_id")
			gotDPoP = r.Header.Get("DPoP")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "at_123", "token_type": "DPoP", "expires_in": 300,
			})
		case "/oauth2/revoke":
			_ = r.ParseForm()
			gotRevokedToken = r.PostForm.Get("token")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"revoked":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := sdk.New(context.Background(), sdk.Config{
		Issuer:       srv.URL,
		ClientID:     "svc-app",
		ClientSecret: "sec-123",
		RedirectURI:  "https://app.example.com/cb",
		Scope:        "openid email orders:read",
		Resource:     "https://api.example.com",
		DPoP:         signer,
	})
	if err != nil {
		t.Fatal(err)
	}

	authURL := client.AuthCodeURL("st", "ch")
	if !strings.Contains(authURL, "scope=openid+email+orders%3Aread") {
		t.Fatalf("custom scope missing in AuthCodeURL: %s", authURL)
	}

	if _, err := client.ClientCredentials(context.Background(), "orders:write"); err != nil {
		t.Fatalf("ClientCredentials: %v", err)
	}
	if gotGrant != "client_credentials" || gotScope != "orders:write" || gotResource != "https://api.example.com" || gotDPoP == "" {
		t.Fatalf("unexpected client_credentials form/dpop: grant=%q scope=%q resource=%q dpop=%q", gotGrant, gotScope, gotResource, gotDPoP)
	}

	// 验证 DPoP proof 包含 ath（RFC 9449 §4.2）
	proofWithAth, err := signer.Proof("GET", "https://api.example.com/orders?page=1", "at_123")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(proofWithAth, ".")
	if len(parts) != 3 {
		t.Fatalf("invalid dpop jwt: %s", proofWithAth)
	}
	payloadBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var payload map[string]any
	_ = json.Unmarshal(payloadBytes, &payload)
	if payload["htu"] != "https://api.example.com/orders" || payload["ath"] == "" {
		t.Fatalf("unexpected dpop payload: %+v", payload)
	}

	if _, err := client.Refresh(context.Background(), "rt_1", "req-id-99"); err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if gotGrant != "refresh_token" || gotReqID != "req-id-99" {
		t.Fatalf("refresh request_id not forwarded: grant=%q reqID=%q", gotGrant, gotReqID)
	}

	if err := client.Revoke(context.Background(), "rt_1", "refresh_token"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if gotRevokedToken != "rt_1" {
		t.Fatalf("revoked token = %q, want rt_1", gotRevokedToken)
	}
}
