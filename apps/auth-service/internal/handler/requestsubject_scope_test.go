package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// scopeReq 构造一个同时携带 iam_sso Cookie 与 Bearer 的登出请求。
func scopeReq(tenant, cookie, bearer string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sso/logout", nil)
	req.Header.Set("X-Tenant-ID", tenant)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookie})
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return req
}

// TestLogoutScopeIgnoresBearerWhenCookieSessionPresent 是 AUTH-10 第 2 点的端到端回归：
// 从请求解析到撤销范围必须闭合，不能只在 Subject 字段上「看起来对了」。
//
// 场景：浏览器持 u1 的 Cookie 会话，同一请求又带一个属于 u1 另一台设备的有效
// Bearer（claims.sid = 另一会话）。修复前 claims.sid 会覆盖 SessionHandle，
// logout.Resolve 于是撤销 token 指向的会话，而真正被登出的 Cookie 会话仍然有效。
func TestLogoutScopeIgnoresBearerWhenCookieSessionPresent(t *testing.T) {
	sessions := sso.NewMemoryStore()
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	other, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	token, err := km.Sign(oidc.TokenClaims{Audience: oidc.UserinfoAudience,
		Subject: "u1", TenantID: "t_1", SessionID: other.Handle,
		FamilyID: "family-other", JTI: "jti-other", IssuedAt: time.Now().Unix(),
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	resolver := NewSubjectResolver(sessions, km)
	subject, apiErr := resolver.Resolve(scopeReq("t_1", sess.ID, token), SubjectSessionOrBearer)
	if apiErr != nil {
		t.Fatalf("resolve: %v", apiErr)
	}

	scope, err := newLogout(nil, nil, nil).Resolve(logoutEvidence{
		TenantID: subject.TenantID, UserID: subject.UserID,
		SessionID: subject.SessionHandle, JTI: subject.JTI, Trust: subject.Trust,
	})
	if err != nil {
		t.Fatalf("resolve scope: %v", err)
	}
	if scope.Target != platformcred.TargetSession {
		t.Fatalf("target = %v, want %v", scope.Target, platformcred.TargetSession)
	}
	if scope.SessionID != sess.Handle {
		t.Fatalf("revoked session = %q, want cookie session %q", scope.SessionID, sess.Handle)
	}
	if scope.SessionID == other.Handle {
		t.Fatal("bearer claims.sid hijacked the revocation target")
	}
	if scope.JTI != "" {
		t.Fatalf("jti = %q, want empty（会话级撤销不携带 token jti）", scope.JTI)
	}
}

// TestLogoutScopeRejectsCrossSubjectCredentials 断言 Cookie 与 Bearer 指向不同
// 主体时不会产出任何撤销范围：两个身份都不可信，只能拒绝这次登出。
func TestLogoutScopeRejectsCrossSubjectCredentials(t *testing.T) {
	sessions := sso.NewMemoryStore()
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	token, err := km.Sign(oidc.TokenClaims{Audience: oidc.UserinfoAudience,
		Subject: "u2", TenantID: "t_1", SessionID: "handle-u2", JTI: "jti-u2",
		IssuedAt: time.Now().Unix(),
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	resolver := NewSubjectResolver(sessions, km)
	subject, apiErr := resolver.Resolve(scopeReq("t_1", sess.ID, token), SubjectSessionOrBearer)
	if apiErr == nil {
		t.Fatalf("cross-subject credentials must be rejected, got %+v", subject)
	}
	if apiErr.Code != response.CodeForbidden {
		t.Fatalf("apiErr = %+v, want %s", apiErr, response.CodeForbidden)
	}
}
