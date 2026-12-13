package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/dpop"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

// recordingDPoP 是可编程的 DPoPVerifier 替身：记录被校验的 method/uri/ath，
// 让测试能断言「端点到底拿什么目标去比对证明」，而不只是看 200/401。
type recordingDPoP struct {
	jkt  string
	err  error
	seen bool

	proof  string
	method string
	uri    string
	ath    string
}

func (f *recordingDPoP) Verify(_ context.Context, proof, method, uri, accessToken string) (dpop.Proof, error) {
	f.seen = true
	f.proof, f.method, f.uri, f.ath = proof, method, uri, accessToken
	if f.err != nil {
		return dpop.Proof{}, f.err
	}
	return dpop.Proof{JKT: f.jkt}, nil
}

// Token 端点必须用「本次请求的 issuer 根」比对 htu。
// per-tenant 端点签出的证明 htu 是 /t/:tenantID/oauth2/token，
// 拿部署 issuer 比对会让所有租户路径的 DPoP 恒失败。
func TestTokenEndpointBindsDPoPProofToRequestIssuer(t *testing.T) {
	cases := []struct {
		name, path, wantURI string
	}{
		{name: "deployment issuer", path: "/oauth2/token", wantURI: "https://auth.example.com/oauth2/token"},
		{name: "tenant issuer", path: "/t/t_1/oauth2/token", wantURI: "https://auth.example.com/t/t_1/oauth2/token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			verify := &recordingDPoP{jkt: "jkt-1"}
			r, _, _ := newOIDCRouter(func(o *testsupport.OIDCRouterOptions) { o.DPoPVerify = verify })

			form := url.Values{"grant_type": {"authorization_code"}, "code": {"nope"}, "client_id": {"app1"}}
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("DPoP", "proof")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)

			if !verify.seen {
				t.Fatalf("proof was not verified: %s", w.Body.String())
			}
			if verify.method != http.MethodPost || verify.uri != tc.wantURI {
				t.Fatalf("verified against %s %s, want POST %s", verify.method, verify.uri, tc.wantURI)
			}
			// 证明通过后失败原因必须来自 grant 校验，而不是 DPoP。
			if strings.Contains(w.Body.String(), "invalid_dpop_proof") {
				t.Fatalf("valid proof rejected: %s", w.Body.String())
			}
		})
	}
}

func TestTokenEndpointRejectsInvalidDPoPProof(t *testing.T) {
	verify := &recordingDPoP{err: dpop.ErrInvalidProof}
	r, _, _ := newOIDCRouter(func(o *testsupport.OIDCRouterOptions) { o.DPoPVerify = verify })

	form := url.Values{"grant_type": {"authorization_code"}, "code": {"nope"}, "client_id": {"app1"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", "proof")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_dpop_proof") {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

// userinfoDPoPRouter 装配一个能完整返回 profile 的 userinfo 路由器：
// 客户端存根同时实现 ClientReader 与 Userinfo reader，DPoP 校验由替身决定。
func userinfoDPoPRouter(t *testing.T, verify handler.DPoPVerifier) (*handler.OIDCRouter, *oidc.KeyManager) {
	t.Helper()
	cl := &handler.Client{
		RedirectURIs: []string{"https://app.example.com/cb"}, PostLogoutRedirectURIs: []string{"https://app.example.com/logout"},
		Status: "active", ClientType: "public", TokenEndpointAuthMethod: "none",
		GrantTypes: []string{"authorization_code"}, Scopes: []string{"openid"},
		ResourceAudiences: []string{oidc.UserinfoAudience},
		TenantID: "t_1", ClientID: "app1", RedirectURI: "https://app.example.com/cb", Name: "dpop test",
	}
	clients := &verifiedClients{
		memClients: &memClients{clients: map[string]*handler.Client{"t_1:app1": cl}},
		user:       &domain.User{Status: "active", Username: "alice", DisplayName: "Alice"},
	}
	r, _, km := newOIDCRouter(func(o *testsupport.OIDCRouterOptions) {
		o.Clients = clients
		o.DPoPVerify = verify
	})
	return r, km
}

func userinfoRequest(t *testing.T, r *handler.OIDCRouter, scheme, token, proof string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/oauth2/userinfo", nil)
	req.Header.Set("Authorization", scheme+" "+token)
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// TestUserinfoEnforcesDPoPForBoundToken 守护 AUTH-16(5)：DPoP-bound token 不能
// 被当作普通 Bearer 使用，缺少或错误的持有证明都必须 401。
func TestUserinfoEnforcesDPoPForBoundToken(t *testing.T) {
	signBound := func(t *testing.T, km *oidc.KeyManager, jkt string) string {
		t.Helper()
		token, err := km.Sign(oidc.TokenClaims{
			TenantID: "t_1", Subject: "u1", ClientID: "app1",
			Audience: oidc.UserinfoAudience, Audiences: []string{oidc.UserinfoAudience},
			Purpose: "access", Scope: "openid", CNFJKT: jkt,
		}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}

	t.Run("bound token without proof", func(t *testing.T) {
		verify := &recordingDPoP{jkt: "jkt-1"}
		r, km := userinfoDPoPRouter(t, verify)
		w := userinfoRequest(t, r, "Bearer", signBound(t, km, "jkt-1"), "")
		if w.Code != http.StatusUnauthorized || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "DPoP ") {
			t.Fatalf("status = %d, www-auth = %q, body = %s", w.Code, w.Header().Get("WWW-Authenticate"), w.Body.String())
		}
		if verify.seen {
			t.Fatal("no proof was sent, verifier must not run")
		}
	})

	t.Run("bound token with mismatched proof", func(t *testing.T) {
		verify := &recordingDPoP{jkt: "other-jkt"}
		r, km := userinfoDPoPRouter(t, verify)
		w := userinfoRequest(t, r, "Bearer", signBound(t, km, "jkt-1"), "proof")
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_dpop_proof") {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
	})

	t.Run("bound token with valid proof", func(t *testing.T) {
		verify := &recordingDPoP{jkt: "jkt-1"}
		r, km := userinfoDPoPRouter(t, verify)
		token := signBound(t, km, "jkt-1")
		w := userinfoRequest(t, r, "DPoP", token, "proof")
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
		if verify.method != http.MethodGet || verify.uri != "https://example.com/oauth2/userinfo" || verify.ath != token {
			t.Fatalf("verified against %s %s ath=%q", verify.method, verify.uri, verify.ath)
		}
	})

	t.Run("unbound token with proof", func(t *testing.T) {
		verify := &recordingDPoP{jkt: "jkt-1"}
		r, km := userinfoDPoPRouter(t, verify)
		token, err := km.Sign(oidc.TokenClaims{
			TenantID: "t_1", Subject: "u1", ClientID: "app1",
			Audience: oidc.UserinfoAudience, Audiences: []string{oidc.UserinfoAudience},
			Purpose: "access", Scope: "openid",
		}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		w := userinfoRequest(t, r, "Bearer", token, "proof")
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "invalid_dpop_proof") {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
	})

	t.Run("unbound token stays bearer", func(t *testing.T) {
		r, km := userinfoDPoPRouter(t, &recordingDPoP{jkt: "jkt-1"})
		token, err := km.Sign(oidc.TokenClaims{
			TenantID: "t_1", Subject: "u1", ClientID: "app1",
			Audience: oidc.UserinfoAudience, Audiences: []string{oidc.UserinfoAudience},
			Purpose: "access", Scope: "openid",
		}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if w := userinfoRequest(t, r, "Bearer", token, ""); w.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
	})
}

// introspectWithProof 发一次带 DPoP 相关字段的 introspect 请求。
func introspectWithProof(t *testing.T, r *handler.OIDCRouter, path, token, proof, method, uri string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{"token": {token}, "token_type_hint": {"access_token"}}
	if proof != "" {
		form.Set("dpop_method", method)
		form.Set("dpop_url", uri)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("resource-server", "s3cret")
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// TestIntrospectDPoPUsesResourceRequestBinding 守护 AUTH-16(6)：持有证明的 htu
// 指向资源服务器那一跳，不能拿 introspect 自己的 URI 去比对；同时 cnf.jkt
// 存在时 token_type 必须是 DPoP。
func TestIntrospectDPoPUsesResourceRequestBinding(t *testing.T) {
	const boundJKT = "jkt-bound"
	const resourceURI = "https://orders.example.com/v1/orders"

	boundToken := func(t *testing.T, km *oidc.KeyManager) string {
		return signRFCIntrospectToken(t, km, oidc.TokenClaims{CNFJKT: boundJKT})
	}

	t.Run("valid proof against resource uri", func(t *testing.T) {
		verify := &recordingDPoP{jkt: boundJKT}
		r, km := newRFCIntrospectRouterWith(t, []string{oidc.UserinfoAudience}, verify)
		token := boundToken(t, km)
		w := introspectWithProof(t, r, "/oauth2/introspect", token, "proof", http.MethodGet, resourceURI)
		payload := decodeRFCIntrospection(t, w)
		if !payload.Active || payload.TokenType != "DPoP" {
			t.Fatalf("payload = %+v (body %s)", payload, w.Body.String())
		}
		if verify.method != http.MethodGet || verify.uri != resourceURI || verify.ath != token {
			t.Fatalf("verified against %s %s ath=%q", verify.method, verify.uri, verify.ath)
		}
	})

	t.Run("missing resource uri is inactive", func(t *testing.T) {
		verify := &recordingDPoP{jkt: boundJKT}
		r, km := newRFCIntrospectRouterWith(t, []string{oidc.UserinfoAudience}, verify)
		token := boundToken(t, km)
		// 只给证明、不给它指向的方法与 URL：无法绑定即 fail-closed。
		form := url.Values{"token": {token}}
		req := httptest.NewRequest(http.MethodPost, "/oauth2/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("resource-server", "s3cret")
		req.Header.Set("DPoP", "proof")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if payload := decodeRFCIntrospection(t, w); payload.Active {
			t.Fatalf("payload without dpop_url must be inactive: %+v", payload)
		}
		if verify.seen {
			t.Fatal("verifier must not run without a resource binding")
		}
	})

	t.Run("mismatched jkt is inactive", func(t *testing.T) {
		verify := &recordingDPoP{jkt: "another-jkt"}
		r, km := newRFCIntrospectRouterWith(t, []string{oidc.UserinfoAudience}, verify)
		token := boundToken(t, km)
		w := introspectWithProof(t, r, "/oauth2/introspect", token, "proof", http.MethodGet, resourceURI)
		if payload := decodeRFCIntrospection(t, w); payload.Active {
			t.Fatalf("mismatched jkt must be inactive: %+v", payload)
		}
	})

	// bearer token 的 token_type 仍是 Bearer，不能被 DPoP 逻辑带偏。
	t.Run("unbound token stays bearer", func(t *testing.T) {
		r, km := newRFCIntrospectRouter(t, []string{oidc.UserinfoAudience})
		token := signRFCIntrospectToken(t, km, oidc.TokenClaims{})
		w := rfcIntrospectRequest(t, r, "/oauth2/introspect", token, "t1", true)
		var payload rfcIntrospectionPayload
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode %q: %v", w.Body.String(), err)
		}
		if !payload.Active || payload.TokenType != "Bearer" {
			t.Fatalf("payload = %+v", payload)
		}
	})
}
