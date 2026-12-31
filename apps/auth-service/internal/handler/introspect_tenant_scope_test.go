package handler_test

import (
	"bytes"
	"context"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"net/http"
	"testing"
	"time"
)

const scopeCheckResource = "/api/v1/orders/:id"

func signedAccessToken(t *testing.T, keys *oidc.KeyManager, tenant, audience string) string {
	t.Helper()
	token, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_" + tenant, TenantID: tenant, Audience: audience, Audiences: []string{audience},
		Scope: "console:admin", Purpose: "access",
	}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
func TestAuthorizeCheckTenantAndRegistrationIsolation(t *testing.T) {
	keys := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	for _, tc := range []struct {
		name, tenant string
		audiences    []string
		status       int
	}{
		{"unregistered", "t1", nil, http.StatusForbidden},
		{"cross tenant", "t2", []string{scopeCheckResource}, http.StatusForbidden},
		{"same tenant", "t1", []string{scopeCheckResource}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := signedAccessToken(t, keys, tc.tenant, scopeCheckResource)
			r := newResourceRouter(keys, tc.audiences, newDecision(keys, true))
			w := introspectReq(r, `{"tenant_id":"t1","token":"`+token+`","resource":"`+scopeCheckResource+`","action":"GET"}`)
			if w.Code != tc.status {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if tc.status != http.StatusOK && bytes.Contains(w.Body.Bytes(), []byte("u_"+tc.tenant)) {
				t.Fatalf("identity leaked: %s", w.Body.String())
			}
			if tc.status == http.StatusOK && !bytes.Contains(w.Body.Bytes(), []byte(`"allowed":true`)) {
				t.Fatal(w.Body.String())
			}
		})
	}
}
