package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestOAuth2RevokeEndpointInvalidatesToken(t *testing.T) {
	revocations := oidc.NewMemoryRevocationStore()
	sessions := sso.NewMemoryStore()
	r, _, km := newOIDCRouterWithGate(oidc.NewTestGate(nil, nil, revocations, ""),
		tenantadmission.NewStubAdmission(), func(o *testsupport.OIDCRouterOptions) {
			o.Sessions = sessions
			o.SessionIss = sessionissue.NewStub(sessions)
			o.Revocation = platformcred.New(authcred.NewRedisSink(revocations, sessions), nil, oidc.DefaultRevocationTTL)
		})

	ctx := context.Background()
	now := time.Now()
	token, err := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: "s1", IssuedAt: now.Unix(),
		ClientID: "app1", Audience: oidc.UserinfoAudience,
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := km.VerifyToken(ctx, token); err != nil {
		t.Fatalf("token should be valid before revoke: %v", err)
	}

	// 调用方必须标识自己：app1 是 public client，用 client_id 认证。
	form := url.Values{"token": {token}, "client_id": {"app1"}}
	req := httptest.NewRequest("POST", "/oauth2/revoke", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Data.(map[string]any)["revoked"] != true {
		t.Fatalf("revoke response = %v", env.Data)
	}
	if _, err := km.VerifyToken(ctx, token); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("token after revoke err = %v, want ErrTokenRevoked", err)
	}

	// 重新登录签发的 token 不受此前撤销影响。
	fresh, _ := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: "s1", IssuedAt: now.Add(time.Second).Unix(),
		ClientID: "app1", Audience: oidc.UserinfoAudience,
	}, 15*time.Minute)
	if _, err := km.VerifyToken(ctx, fresh); err != nil {
		t.Fatalf("fresh token should be valid: %v", err)
	}
}

func TestSSOLogoutInvalidatesAccessTokenWithoutUserHeader(t *testing.T) {
	sessions := sso.NewMemoryStore()
	revocations := oidc.NewMemoryRevocationStore()
	r, _, km := newOIDCRouterWithGate(oidc.NewTestGate(nil, nil, revocations, ""),
		tenantadmission.NewStubAdmission(), func(o *testsupport.OIDCRouterOptions) {
			o.Sessions = sessions
			o.SessionIss = sessionissue.NewStub(sessions)
			o.Revocation = platformcred.New(authcred.NewRedisSink(revocations, sessions), nil, oidc.DefaultRevocationTTL)
		})

	ctx := context.Background()
	sess, err := sessions.Create(ctx, "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// token 的 sid 是公开句柄（与签发链路一致），不是 Cookie 口令。
	old, _ := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: sess.Handle, IssuedAt: now.Unix(),
	}, 15*time.Minute)

	req := httptest.NewRequest("POST", "/api/v1/sso/logout", nil)
	req.Header.Set("X-Tenant-ID", "t_1")
	req.AddCookie(&http.Cookie{Name: "iam_sso", Value: sess.ID})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("logout status = %d, body = %s", w.Code, w.Body.String())
	}
	if _, err := km.VerifyToken(ctx, old); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("token after logout err = %v, want ErrTokenRevoked", err)
	}
	if _, err := sessions.Get(ctx, "t_1", sess.ID); err != sso.ErrNoSession {
		t.Fatal("sso session should be deleted")
	}
}

func TestSSOLogoutRejectsUnverifiedUserHeader(t *testing.T) {
	r, _, _ := newOIDCRouter()
	req := httptest.NewRequest("POST", "/api/v1/sso/logout", nil)
	req.Header.Set("X-Tenant-ID", "t_1")
	req.Header.Set("X-User-ID", "victim")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("forged logout status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestDiscoveryAdvertisesRevocationEndpoint(t *testing.T) {
	r, _, _ := newOIDCRouter()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/openid-configuration", nil))
	var data map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &data)
	if data["revocation_endpoint"] != "https://auth.example.com/oauth2/revoke" {
		t.Fatalf("revocation_endpoint = %v", data["revocation_endpoint"])
	}
}
