package handler_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
)

// 三种端点共享同一个 SubjectResolver interface，信任级别由 policy 表达。
// 这些测试直接打 module 的 interface，不经过各 handler。

func reqWith(tenant, user, cookie, bearer string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/subject", nil)
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	if user != "" {
		req.Header.Set("X-User-ID", user)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookie})
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return req
}

func newSubjectFixture(t *testing.T) (*handler.SubjectResolver, *sso.MemoryStore, *oidc.KeyManager, string) {
	t.Helper()
	sessions := sso.NewMemoryStore()
	sess, err := sessions.Create(context.Background(), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	km := oidc.NewKeyManager("https://auth.example.com")
	if _, err := km.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	token, err := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: sess.ID, IssuedAt: time.Now().Unix(),
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return handler.NewSubjectResolver(sessions, km), sessions, km, token
}

func TestSubjectSessionOnlyAcceptsValidSession(t *testing.T) {
	sessions := sso.NewMemoryStore()
	s, _ := sessions.Create(context.Background(), "t_1", "u1", time.Hour)
	r := handler.NewSubjectResolver(sessions, nil)

	sub, apiErr := r.Resolve(reqWith("t_1", "", s.ID, ""), handler.SubjectSessionOnly)
	if apiErr != nil {
		t.Fatalf("unexpected error: %v", apiErr)
	}
	if sub.TenantID != "t_1" || sub.UserID != "u1" || sub.Trust != handler.TrustSession {
		t.Fatalf("subject = %+v", sub)
	}
}

func TestSubjectSessionOnlyRejectsBearerWithoutSession(t *testing.T) {
	_, _, _, token := newSubjectFixture(t)
	// module 未注入 keys，Bearer 路径不可用；SessionOnly 更不接受 Bearer。
	r := handler.NewSubjectResolver(nil, nil)
	if _, apiErr := r.Resolve(reqWith("t_1", "", "", token), handler.SubjectSessionOnly); apiErr == nil {
		t.Fatal("session-only policy must reject bearer-only request")
	}
}

func TestSubjectSessionOnlyRejectsMissingTenant(t *testing.T) {
	sessions := sso.NewMemoryStore()
	s, _ := sessions.Create(context.Background(), "t_1", "u1", time.Hour)
	r := handler.NewSubjectResolver(sessions, nil)
	if _, apiErr := r.Resolve(reqWith("", "", s.ID, ""), handler.SubjectSessionOnly); apiErr == nil {
		t.Fatal("missing tenant must be rejected")
	}
}

func TestSubjectSessionOrBearerAcceptsBearer(t *testing.T) {
	r, _, _, token := newSubjectFixture(t)
	sub, apiErr := r.Resolve(reqWith("t_1", "", "", token), handler.SubjectSessionOrBearer)
	if apiErr != nil {
		t.Fatalf("unexpected error: %v", apiErr)
	}
	if sub.UserID != "u1" || sub.Trust != handler.TrustBearer {
		t.Fatalf("subject = %+v", sub)
	}
}

func TestSubjectSessionOrBearerRejectsForgedUserHeader(t *testing.T) {
	r, _, _, _ := newSubjectFixture(t)
	// 无会话、无 Bearer，仅伪造 X-User-ID → 必须拒绝。
	if _, apiErr := r.Resolve(reqWith("t_1", "victim", "", ""), handler.SubjectSessionOrBearer); apiErr == nil {
		t.Fatal("forged X-User-ID must be rejected without session/bearer")
	}
}

func TestSubjectSessionOrBearerRejectsTenantMismatch(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com")
	km.GenerateKey()
	token, _ := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_other", IssuedAt: time.Now().Unix(),
	}, 15*time.Minute)
	r := handler.NewSubjectResolver(nil, km)
	// header t_1，token tid=t_other → 不得用 token 主体。
	if _, apiErr := r.Resolve(reqWith("t_1", "", "", token), handler.SubjectSessionOrBearer); apiErr == nil {
		t.Fatal("bearer tenant mismatch must be rejected")
	}
}

func TestSubjectSessionOrBearerRejectsSessionUserConflict(t *testing.T) {
	sessions := sso.NewMemoryStore()
	s, _ := sessions.Create(context.Background(), "t_1", "u1", time.Hour)
	r := handler.NewSubjectResolver(sessions, nil)
	// 会话用户 u1，但 X-User-ID=victim → 冲突拒绝。
	if _, apiErr := r.Resolve(reqWith("t_1", "victim", s.ID, ""), handler.SubjectSessionOrBearer); apiErr == nil {
		t.Fatal("session/user-header mismatch must be rejected")
	}
}
