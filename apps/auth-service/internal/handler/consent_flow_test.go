package handler_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

// TestAuthorizeRedirectsToConsentWhenRequired 守护 R-06：consent_required 租户
// 首次跨应用授权必须跳同意页，且一次性事务 token 不能出现在 RP 回调里。
func TestAuthorizeRedirectsToConsentWhenRequired(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.ConsentRequired = true
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.NewWithTransactions(adm, sessions,
		authtxn.New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts)))
	if err != nil {
		t.Fatal(err)
	}
	r, _, _ := newOIDCRouterWithAdmission(adm, func(o *testsupport.OIDCRouterOptions) {
		o.Sessions = sessions
		o.SessionIss = issuer
	})
	sessionCtx := domain.WithCredentialVersion(
		authn.WithContext(context.Background(), authn.Context{
			TenantID: "t_1", UserID: "u1", Methods: []string{"pwd"}, AuthTime: time.Now(),
			CredentialVersion: 1,
		}), 1)
	sess, err := sessions.Create(sessionCtx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	verifier, _ := oidc.GenerateCodeVerifier()
	q := url.Values{}
	q.Set("tenant_id", "t_1")
	q.Set("client_id", "app1")
	q.Set("redirect_uri", "https://app.example.com/cb")
	q.Set("response_type", "code")
	q.Set("scope", "openid profile")
	q.Set("state", "xyz")
	q.Set("code_challenge_method", "S256")
	q.Set("code_challenge", oidc.CodeChallenge(verifier))

	req := httptest.NewRequest(http.MethodGet, "/oauth2/authorize?"+pushAuthorize(t, r, "", q, "").Encode(), nil)
	req.AddCookie(&http.Cookie{Name: sessionissue.CookieName, Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusFound {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	location := w.Header().Get("Location")
	if !strings.Contains(location, "/consent?") || !strings.Contains(location, "token=") {
		t.Fatalf("expected consent redirect, got %q", location)
	}
	if strings.Contains(location, "code=") {
		t.Fatalf("authorization code must not be issued before consent: %q", location)
	}
}
