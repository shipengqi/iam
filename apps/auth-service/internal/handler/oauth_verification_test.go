package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

type recordingIntrospectAuth struct {
	wantID     string
	wantSecret string
	audiences  []string
	gotID      string
	gotSecret  string
}

func (a *recordingIntrospectAuth) Authenticate(_ context.Context, tenantID, clientID, secret string) (handler.IntrospectCaller, error) {
	a.gotID = clientID
	a.gotSecret = secret
	if clientID != a.wantID || secret != a.wantSecret {
		return handler.IntrospectCaller{}, handler.ErrIntrospectCallerDenied
	}
	return handler.IntrospectCaller{
		TenantID: tenantID, ClientID: clientID, ResourceAudiences: a.audiences,
	}, nil
}

// TestIntrospectAndAuthorizeCheckDecodeRFC6749BasicCredentials guards the
// RFC 6749 §2.3.1 contract with packages/go/sdk/introspect.go (which sends
// url.QueryEscape'd Basic credentials): secrets containing +, /, =, %, @ must
// authenticate identically on both /oauth2/introspect and /oauth2/authorize-check.
func TestIntrospectAndAuthorizeCheckDecodeRFC6749BasicCredentials(t *testing.T) {
	const rawID = "rs/app+1@prod"
	const rawSecret = "sec+ret/with=chars%20and@sign"

	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	token, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		TenantID: "t1", Subject: "u1", ClientID: rawID, Audience: "https://api.example.com",
		Scope: "openid", CredentialVersion: 1,
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	auth := &recordingIntrospectAuth{
		wantID: rawID, wantSecret: rawSecret,
		audiences: []string{"https://api.example.com"},
	}
	r := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys:           keys,
		Issuer:         "https://auth.example.com",
		Introspector:   &fakeIntrospector{resp: &authpb.AuthorizeResponse{Allowed: true, UserId: "u1", TenantId: "t1"}},
		IntrospectAuth: auth,
	})

	// 1. /oauth2/introspect with RFC 6749 §2.3.1 query-escaped Basic header.
	form := url.Values{"token": {token}, "tenant_id": {"t1"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(rawID), url.QueryEscape(rawSecret))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("introspect status = %d, want 200; body = %s", w.Code, w.Body.String())
	}
	var introResp struct {
		Active bool `json:"active"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &introResp); err != nil || !introResp.Active {
		t.Fatalf("introspect response = %s (%v), want active:true", w.Body.String(), err)
	}
	if auth.gotID != rawID || auth.gotSecret != rawSecret {
		t.Fatalf("decoded credentials = (%q, %q), want (%q, %q)", auth.gotID, auth.gotSecret, rawID, rawSecret)
	}

	// 2. /oauth2/authorize-check with RFC 6749 §2.3.1 query-escaped Basic header.
	auth.gotID, auth.gotSecret = "", ""
	body, _ := json.Marshal(map[string]any{
		"tenant_id": "t1", "token": token,
		"resource": "https://api.example.com", "action": "read",
	})
	req2 := httptest.NewRequest(http.MethodPost, "/oauth2/authorize-check", bytes.NewReader(body))
	req2.Header.Set("Content-Type", "application/json")
	req2.SetBasicAuth(url.QueryEscape(rawID), url.QueryEscape(rawSecret))
	w2 := httptest.NewRecorder()
	r.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("authorize-check status = %d, want 200; body = %s", w2.Code, w2.Body.String())
	}
	if auth.gotID != rawID || auth.gotSecret != rawSecret {
		t.Fatalf("authorize-check decoded = (%q, %q), want (%q, %q)", auth.gotID, auth.gotSecret, rawID, rawSecret)
	}

	// 3. Malformed URL encoding in Basic header fails with 401 invalid_client.
	reqBad := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(form.Encode()))
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBad.SetBasicAuth("bad%ZZid", "secret")
	wBad := httptest.NewRecorder()
	r.ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusUnauthorized {
		t.Fatalf("malformed encoding status = %d, want 401; body = %s", wBad.Code, wBad.Body.String())
	}
}

type toggleAccountChecker struct {
	disabled bool
	calls    int
}

func (c *toggleAccountChecker) Check(context.Context, string, string, int64) error {
	c.calls++
	if c.disabled {
		return credentialstate.ErrAccountDisabled
	}
	return nil
}

// TestDisabledAccountSurfacesUserDisabledThroughIdentityAndMemoizesPerRequest
// verifies both sentinel propagation (credentialstate.ErrAccountDisabled ->
// credentialgate.ErrAccountDisabled -> oidc.ErrAccountDisabled ->
// identity.ReasonUserDisabled) while keeping oidc.ErrTokenRevoked compatibility,
// and verifies credentialgate.WithMemo deduplicates checks within one request.
func TestDisabledAccountSurfacesUserDisabledThroughIdentityAndMemoizesPerRequest(t *testing.T) {
	checker := &toggleAccountChecker{}
	gate := credentialgate.Memoized(oidc.NewTestGate(checker, nil, oidc.NewMemoryRevocationStore(), ""))
	keys := oidc.NewKeyManager("https://auth.example.com", gate)
	token, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		TenantID: "t1", Subject: "u_disabled", ClientID: "app1", Audience: "https://api.example.com",
		Scope: "openid", CredentialVersion: 1,
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	checker.disabled = true
	checker.calls = 0

	ctx := credentialgate.WithMemo(context.Background())
	_, verifyErr := keys.VerifyAccessToken(ctx, token, "https://api.example.com")
	if !errors.Is(verifyErr, oidc.ErrAccountDisabled) || !errors.Is(verifyErr, oidc.ErrTokenRevoked) {
		t.Fatalf("verifyErr = %v, want both ErrAccountDisabled and ErrTokenRevoked", verifyErr)
	}

	resolver := identity.New(identity.Deps{
		Verifier:  verifyAccessAdapter{keys: keys, audience: "https://api.example.com"},
		Admission: tenantadmission.NewStubAdmission(),
	})
	_, reason, _ := resolver.Resolve(ctx, token, "t1")
	if reason != identity.ReasonUserDisabled {
		t.Fatalf("identity reason = %q, want %q", reason, identity.ReasonUserDisabled)
	}
	if checker.calls != 1 {
		t.Fatalf("checker calls within memoized request = %d, want 1", checker.calls)
	}
}

type verifyAccessAdapter struct {
	keys     *oidc.KeyManager
	audience string
}

func (a verifyAccessAdapter) VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error) {
	return a.keys.VerifyAccessToken(ctx, token, a.audience)
}
