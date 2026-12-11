package handler_test

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

// 本文件守护 AUTH-04：/oauth2/authorize-check 的调用方租户是判定作用域的唯一来源。
// 三条约束各自独立失败关闭——未登记判定范围、跨租户 token、决策器回传跨租户结论。

const scopeCheckResource = "/api/v1/orders/:id"

// signedAccessToken 签发一个属于 tenant 的 access token，audience 由调用方指定。
// 用生产 NewTestGate 而不是空门禁，保证 token 能通过真实验签路径。
func signedAccessToken(t *testing.T, keys *oidc.KeyManager, tenant, audience string) string {
	t.Helper()
	if _, err := keys.GenerateKey(tenant); err != nil {
		t.Fatalf("generate key for %s: %v", tenant, err)
	}
	token, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_" + tenant, TenantID: tenant, Audience: audience,
		Audiences: []string{audience}, Purpose: "access",
	}, time.Hour)
	if err != nil {
		t.Fatalf("sign token for %s: %v", tenant, err)
	}
	return token
}

func scopeCheckRouter(t *testing.T, keys *oidc.KeyManager, audiences []string, i handler.Introspector) *handler.OIDCRouter {
	t.Helper()
	gin.SetMode(gin.TestMode)
	return testsupport.OIDCRouter(testsupport.OIDCRouterOptions{
		Keys: keys, Issuer: "iss", Introspector: i,
		IntrospectAuth: handler.StaticIntrospectAuthenticator{ResourceAudiences: audiences},
	})
}

// TestAuthorizeCheckFailsClosedWithoutRegisteredAudience 守护 AUTH-04 第一处缺陷：
// 调用方没有登记 resource_audiences 时，「没有判定范围」必须读成「什么都不能判」，
// 而不是「什么都能判」。判定器不得被调用，避免先算后拒仍然泄露结论。
func TestAuthorizeCheckFailsClosedWithoutRegisteredAudience(t *testing.T) {
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{
		Allowed: true, UserId: "u_t1", TenantId: "t1",
	}}
	r := scopeCheckRouter(t, oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, "")), nil, fake)

	w := introspectReq(r, `{"tenant_id":"t1","token":"jwt","resource":"`+scopeCheckResource+`","action":"get"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (no registered audience): %s", w.Code, w.Body.String())
	}
	if fake.req != nil {
		t.Fatal("policy decision must not run for a caller without registered audiences")
	}
	if bytes.Contains(w.Body.Bytes(), []byte("u_t1")) {
		t.Fatalf("denied response leaked identity: %s", w.Body.String())
	}
}

// TestAuthorizeCheckRejectsCrossTenantToken 守护 AUTH-04 第二处缺陷：A 租户资源
// 服务器提交 B 租户的 token 时，端点必须拒绝，不能把 B 的 user_id / roles /
// policy_version 回给 A。修复前这里会带着 B 的 token 直接判定并回传。
func TestAuthorizeCheckRejectsCrossTenantToken(t *testing.T) {
	keys := oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, ""))
	tokenB := signedAccessToken(t, keys, "t2", scopeCheckResource)
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{
		Allowed: true, UserId: "u_t2", TenantId: "t2", Roles: []string{"admin"},
	}}
	r := scopeCheckRouter(t, keys, []string{scopeCheckResource}, fake)

	w := introspectReq(r, `{"tenant_id":"t1","token":"`+tokenB+`","resource":"`+scopeCheckResource+`","action":"get"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (cross-tenant token): %s", w.Code, w.Body.String())
	}
	if fake.req != nil {
		t.Fatal("policy decision must not run for a token from another tenant")
	}
	if bytes.Contains(w.Body.Bytes(), []byte("u_t2")) || bytes.Contains(w.Body.Bytes(), []byte("admin")) {
		t.Fatalf("denied response leaked tenant B facts: %s", w.Body.String())
	}
}

// TestAuthorizeCheckPinsCallerTenantToDecider 是跨租户拒绝的正向对照：同租户
// token 仍正常判定，且决策器收到的 TenantId 必须被钉成调用方租户——判定作用域
// 不能由请求体或 token 自行决定。
func TestAuthorizeCheckPinsCallerTenantToDecider(t *testing.T) {
	keys := oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, ""))
	tokenA := signedAccessToken(t, keys, "t1", scopeCheckResource)
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{
		Allowed: true, UserId: "u_t1", TenantId: "t1", IdentityTenantId: "t1",
		Roles: []string{"viewer"},
	}}
	r := scopeCheckRouter(t, keys, []string{scopeCheckResource}, fake)

	w := introspectReq(r, `{"tenant_id":"t1","token":"`+tokenA+`","resource":"`+scopeCheckResource+`","action":"GET"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	if fake.req == nil {
		t.Fatal("policy decision did not run for a same-tenant token")
	}
	if fake.req.GetTenantId() != "t1" {
		t.Fatalf("decider tenant = %q, want t1 (pinned to caller tenant)", fake.req.GetTenantId())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte(`"allowed":true`)) {
		t.Fatalf("body = %s", w.Body.String())
	}
}

// TestAuthorizeCheckRejectsDecisionOutsideCallerTenant 是纵深防御：即使决策器
// 忽略 TenantId、回了另一个租户的结论，端点也不得把这份结论当作调用方的结果。
func TestAuthorizeCheckRejectsDecisionOutsideCallerTenant(t *testing.T) {
	keys := oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, ""))
	tokenA := signedAccessToken(t, keys, "t1", scopeCheckResource)
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{
		Allowed: true, UserId: "u_t2", TenantId: "t2", IdentityTenantId: "t2",
	}}
	r := scopeCheckRouter(t, keys, []string{scopeCheckResource}, fake)

	w := introspectReq(r, `{"tenant_id":"t1","token":"`+tokenA+`","resource":"`+scopeCheckResource+`","action":"get"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (decision outside caller tenant): %s", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte("u_t2")) {
		t.Fatalf("denied response leaked tenant B identity: %s", w.Body.String())
	}
}

// TestAuthorizeCheckRejectsTokenWithoutTenantClaim 证明「claims 缺 tid」不会被
// 当作「租户相同」：无租户的 token 无法与调用方租户对齐，必须失败关闭。
func TestAuthorizeCheckRejectsTokenWithoutTenantClaim(t *testing.T) {
	keys := oidc.NewKeyManager("iss", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := keys.GenerateKey("t1"); err != nil {
		t.Fatalf("generate key: %v", err)
	}
	token, err := keys.SignWithContext(context.Background(), oidc.TokenClaims{
		Subject: "u_no_tenant", Audience: scopeCheckResource,
		Audiences: []string{scopeCheckResource}, Purpose: "access",
	}, time.Hour)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	fake := &fakeIntrospector{resp: &authpb.AuthorizeResponse{Allowed: true, UserId: "u_no_tenant"}}
	r := scopeCheckRouter(t, keys, []string{scopeCheckResource}, fake)

	w := introspectReq(r, `{"tenant_id":"t1","token":"`+token+`","resource":"`+scopeCheckResource+`","action":"get"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (token without tid): %s", w.Code, w.Body.String())
	}
	if fake.req != nil {
		t.Fatal("policy decision must not run for a token without a tenant claim")
	}
}
