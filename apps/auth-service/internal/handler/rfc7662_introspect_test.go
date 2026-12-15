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

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
)

type rfcIntrospectionPayload struct {
	Active        bool     `json:"active"`
	Scope         string   `json:"scope"`
	ClientID      string   `json:"client_id"`
	Subject       string   `json:"sub"`
	Expires       int64    `json:"exp"`
	IssuedAt      int64    `json:"iat"`
	Audience      string   `json:"aud"`
	Issuer        string   `json:"iss"`
	TokenType     string   `json:"token_type"`
	Permissions   []string `json:"permissions"`
	ActorType     string   `json:"actor_type"`
	TenantID      string   `json:"tid"`
	PolicyVersion int64    `json:"pv"`
	JTI           string   `json:"jti"`
}

func newRFCIntrospectRouter(t *testing.T, callerAudiences []string) (*handler.OIDCRouter, *oidc.KeyManager) {
	t.Helper()
	return newRFCIntrospectRouterWith(t, callerAudiences, nil)
}

// newRFCIntrospectRouterWith 允许注入 DPoP 校验替身；nil 表示不接受证明。
func newRFCIntrospectRouterWith(t *testing.T, callerAudiences []string, dpopVerify handler.DPoPVerifier) (*handler.OIDCRouter, *oidc.KeyManager) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	issuer := "https://auth.example.com"
	keys := oidc.NewKeyManager(issuer, oidc.NewTestGate(nil, nil, nil, ""))
	hash, err := passwordhash.Default().Hash("s3cret")
	if err != nil {
		t.Fatal(err)
	}
	client := &oidc.Client{
		TenantID: "t1", ClientID: "resource-server", Name: "resource server",
		ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
		Status: "active", SecretHash: hash,
		GrantTypes: []string{"client_credentials"}, Scopes: []string{"introspect"},
		ResourceAudiences: callerAudiences,
	}
	clients := &memClients{clients: map[string]*handler.Client{"t1:resource-server": client}}
	router := testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys: keys, Issuer: issuer, Introspector: allowIntrospector{},
		Clients: clients, IntrospectAuth: handler.NewClientIntrospectAuthenticator(clients),
		DPoPVerify: dpopVerify,
	})
	return router, keys
}

func signRFCIntrospectToken(t *testing.T, keys *oidc.KeyManager, claims oidc.TokenClaims) string {
	t.Helper()
	if claims.Subject == "" {
		claims.Subject = "u1"
	}
	if claims.TenantID == "" {
		claims.TenantID = "t1"
	}
	if claims.Audience == "" {
		claims.Audience = oidc.UserinfoAudience
	}
	claims.Audiences = []string{claims.Audience}
	claims.Purpose = "access"
	token, err := keys.SignWithContext(context.Background(), claims, time.Hour)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return token
}

func rfcIntrospectRequest(t *testing.T, router *handler.OIDCRouter, path, token string, tenantField string, withAuth bool) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{}
	form.Set("token", token)
	form.Set("token_type_hint", "access_token")
	if tenantField != "" {
		form.Set("tenant_id", tenantField)
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if withAuth {
		req.SetBasicAuth("resource-server", "s3cret")
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func decodeRFCIntrospection(t *testing.T, w *httptest.ResponseRecorder) rfcIntrospectionPayload {
	t.Helper()
	var payload rfcIntrospectionPayload
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode introspection %q: %v", w.Body.String(), err)
	}
	return payload
}

// TestRFC7662IntrospectActiveResponse 证明标准 introspect 返回顶层 active 响应，
// permissions 只列能力 scope，OIDC 内建 scope 不混入。
func TestRFC7662IntrospectActiveResponse(t *testing.T) {
	router, keys := newRFCIntrospectRouter(t, []string{oidc.UserinfoAudience})
	token := signRFCIntrospectToken(t, keys, oidc.TokenClaims{
		ClientID: "orders-app", Scope: "openid profile orders:read orders:write",
		ActorType: "user", PolicyVersion: 3,
	})

	w := rfcIntrospectRequest(t, router, "/oauth2/introspect", token, "t1", true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	payload := decodeRFCIntrospection(t, w)
	if !payload.Active || payload.Subject != "u1" || payload.ClientID != "orders-app" ||
		payload.Audience != oidc.UserinfoAudience || payload.TokenType != "Bearer" ||
		payload.TenantID != "t1" || payload.PolicyVersion != 3 || payload.JTI == "" {
		t.Fatalf("payload = %+v", payload)
	}
	if payload.Scope != "openid profile orders:read orders:write" {
		t.Fatalf("scope = %q", payload.Scope)
	}
	if strings.Join(payload.Permissions, ",") != "orders:read,orders:write" {
		t.Fatalf("permissions = %v", payload.Permissions)
	}
	if payload.Issuer != "https://auth.example.com/t/t1" || payload.Expires <= payload.IssuedAt {
		t.Fatalf("iss/exp/iat = %q/%d/%d", payload.Issuer, payload.Expires, payload.IssuedAt)
	}
}

// TestRFC7662IntrospectInvalidTokenIsInactive 无效 token 一律 200 active:false。
func TestRFC7662IntrospectInvalidTokenIsInactive(t *testing.T) {
	router, _ := newRFCIntrospectRouter(t, []string{oidc.UserinfoAudience})
	w := rfcIntrospectRequest(t, router, "/oauth2/introspect", "not-a-jwt", "t1", true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if payload := decodeRFCIntrospection(t, w); payload.Active {
		t.Fatalf("invalid token must be inactive: %+v", payload)
	}
}

// TestRFC7662IntrospectRequiresCallerAuth 401 只留给调用方认证失败。
func TestRFC7662IntrospectRequiresCallerAuth(t *testing.T) {
	router, keys := newRFCIntrospectRouter(t, []string{oidc.UserinfoAudience})
	token := signRFCIntrospectToken(t, keys, oidc.TokenClaims{})
	w := rfcIntrospectRequest(t, router, "/oauth2/introspect", token, "t1", false)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), `"invalid_client"`) {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
}

// TestRFC7662IntrospectAudienceBoundary 调用方只能 introspect 自己登记的 audience。
func TestRFC7662IntrospectAudienceBoundary(t *testing.T) {
	router, keys := newRFCIntrospectRouter(t, []string{"https://other.example/api"})
	token := signRFCIntrospectToken(t, keys, oidc.TokenClaims{})
	w := rfcIntrospectRequest(t, router, "/oauth2/introspect", token, "t1", true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if payload := decodeRFCIntrospection(t, w); payload.Active {
		t.Fatalf("other audience must be inactive: %+v", payload)
	}
}

// TestRFC7662IntrospectPerTenantRoute per-tenant 端点从路径取租户，不再依赖 body tenant_id。
func TestRFC7662IntrospectPerTenantRoute(t *testing.T) {
	router, keys := newRFCIntrospectRouter(t, []string{oidc.UserinfoAudience})
	token := signRFCIntrospectToken(t, keys, oidc.TokenClaims{})
	w := rfcIntrospectRequest(t, router, "/t/t1/oauth2/introspect", token, "", true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if payload := decodeRFCIntrospection(t, w); !payload.Active {
		t.Fatalf("payload = %+v", payload)
	}
}

// TestRFC7662IntrospectDPoPBoundNeedsProof DPoP-bound token 缺持有证明时不返回 active:true。
func TestRFC7662IntrospectDPoPBoundNeedsProof(t *testing.T) {
	router, keys := newRFCIntrospectRouter(t, []string{oidc.UserinfoAudience})
	token := signRFCIntrospectToken(t, keys, oidc.TokenClaims{CNFJKT: "jkt-bound"})
	w := rfcIntrospectRequest(t, router, "/oauth2/introspect", token, "t1", true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if payload := decodeRFCIntrospection(t, w); payload.Active {
		t.Fatalf("unproven DPoP token must be inactive: %+v", payload)
	}
}

// TestLegacyIntrospectPathRemoved 旧 envelope 路径不再暴露。
func TestLegacyIntrospectPathRemoved(t *testing.T) {
	router, _ := newRFCIntrospectRouter(t, []string{oidc.UserinfoAudience})
	w := rfcIntrospectRequest(t, router, "/api/v1/introspect", "jwt", "t1", true)
	if w.Code != http.StatusNotFound {
		t.Fatalf("legacy path status = %d, want 404", w.Code)
	}
}

// signRFCIntrospectTokenWithAudiences 签发携带指定 audience 列表的 access token。
func signRFCIntrospectTokenWithAudiences(t *testing.T, keys *oidc.KeyManager, claims oidc.TokenClaims, audiences []string) string {
	t.Helper()
	if claims.Subject == "" {
		claims.Subject = "u1"
	}
	if claims.TenantID == "" {
		claims.TenantID = "t1"
	}
	claims.Audience = audiences[0]
	claims.Audiences = audiences
	claims.Purpose = "access"
	token, err := keys.SignWithContext(context.Background(), claims, time.Hour)
	if err != nil {
		t.Fatalf("sign token: %v", err)
	}
	return token
}

// TestRFC7662IntrospectMatchesAnyRegisteredAudience 调用方登记多个 audience 时，
// token 命中任意一个即 active；验签只做一次，audience 归属按交集判定。
func TestRFC7662IntrospectMatchesAnyRegisteredAudience(t *testing.T) {
	router, keys := newRFCIntrospectRouter(t, []string{
		"https://a.example/api", "https://b.example/api", "https://c.example/api",
	})
	token := signRFCIntrospectTokenWithAudiences(t, keys, oidc.TokenClaims{ClientID: "orders-app"},
		[]string{"https://c.example/api"})
	w := rfcIntrospectRequest(t, router, "/oauth2/introspect", token, "t1", true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	payload := decodeRFCIntrospection(t, w)
	if !payload.Active || payload.Audience != "https://c.example/api" {
		t.Fatalf("registered audience must be active: %+v", payload)
	}
}

// TestRFC7662IntrospectRejectsUnregisteredAudience token 自带多个 audience，
// 但一个都不在调用方登记范围内时必须 inactive。
func TestRFC7662IntrospectRejectsUnregisteredAudience(t *testing.T) {
	router, keys := newRFCIntrospectRouter(t, []string{"https://a.example/api"})
	token := signRFCIntrospectTokenWithAudiences(t, keys, oidc.TokenClaims{},
		[]string{"https://b.example/api", "https://c.example/api"})
	w := rfcIntrospectRequest(t, router, "/oauth2/introspect", token, "t1", true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if payload := decodeRFCIntrospection(t, w); payload.Active {
		t.Fatalf("unregistered audiences must be inactive: %+v", payload)
	}
}

// TestRFC7662IntrospectRejectsCrossTenantToken 验签成功但 token 租户与调用方
// 租户不一致时也必须 inactive，不能因 audience 命中而泄漏跨租户身份。
func TestRFC7662IntrospectRejectsCrossTenantToken(t *testing.T) {
	router, keys := newRFCIntrospectRouter(t, []string{oidc.UserinfoAudience})
	token := signRFCIntrospectToken(t, keys, oidc.TokenClaims{TenantID: "t2"})
	w := rfcIntrospectRequest(t, router, "/oauth2/introspect", token, "t1", true)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if payload := decodeRFCIntrospection(t, w); payload.Active {
		t.Fatalf("cross-tenant token must be inactive: %+v", payload)
	}
}
