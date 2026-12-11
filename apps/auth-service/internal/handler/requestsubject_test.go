package handler_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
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
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	// sid 是公开句柄，与签发链路一致；Cookie 口令从不进 token。
	token, err := km.Sign(oidc.TokenClaims{Audience: oidc.UserinfoAudience,
		Subject: "u1", TenantID: "t_1", SessionID: sess.Handle, IssuedAt: time.Now().Unix(),
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return handler.NewSubjectResolver(sessions, km), sessions, km, token
}

func TestSubjectSessionOnlyAcceptsValidSession(t *testing.T) {
	sessions := sso.NewMemoryStore()
	s, _ := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	r := handler.NewSubjectResolver(sessions, nil)

	sub, apiErr := r.Resolve(reqWith("t_1", "", s.ID, ""), handler.SubjectSessionOnly)
	if apiErr != nil {
		t.Fatalf("unexpected error: %v", apiErr)
	}
	if sub.TenantID != "t_1" || sub.UserID != "u1" || sub.Trust != handler.TrustSession {
		t.Fatalf("subject = %+v", sub)
	}
	// 主体携带的会话标识必须是公开句柄：它会被写进 token 的 sid 与撤销范围，
	// 若这里是 Cookie 口令，等于把 HttpOnly 会话口令发给 RP。
	if sub.SessionHandle != s.Handle {
		t.Fatalf("SessionHandle = %q, want public handle %q", sub.SessionHandle, s.Handle)
	}
	if sub.SessionHandle == s.ID {
		t.Fatal("subject leaked the iam_sso cookie value as session id")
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
	s, _ := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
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
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("")
	token, _ := km.Sign(oidc.TokenClaims{Audience: oidc.UserinfoAudience,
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
	s, _ := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	r := handler.NewSubjectResolver(sessions, nil)
	// 会话用户 u1，但 X-User-ID=victim → 冲突拒绝。
	if _, apiErr := r.Resolve(reqWith("t_1", "victim", s.ID, ""), handler.SubjectSessionOrBearer); apiErr == nil {
		t.Fatal("session/user-header mismatch must be rejected")
	}
}

// revocationUnavailableVerifier 模拟「撤销存储（Redis）读失败」：验签后无法确认 token
// 是否已被撤销，*oidc.KeyManager 会以 %w 包装 oidc.ErrRevocationUnavailable 返回。
type revocationUnavailableVerifier struct{ calls int }

func (v *revocationUnavailableVerifier) VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error) {
	v.calls++
	return oidc.TokenClaims{Audience: oidc.UserinfoAudience}, fmt.Errorf("%w: redis read timeout", oidc.ErrRevocationUnavailable)
}

// countingSessionStore 统计会话读取次数，用于断言失败路径没有触发额外下游查询。
type countingSessionStore struct {
	*sso.MemoryStore
	gets int
}

func (s *countingSessionStore) Get(ctx context.Context, tenantID, sessionID string) (*sso.Session, error) {
	s.gets++
	return s.MemoryStore.Get(ctx, tenantID, sessionID)
}

// TestSubjectRevocationUnavailableFailsClosed 是 C5a2-1 的核心行为断言：
// 撤销存储不可用时必须 503 fail-closed，而不是被 `err == nil` 吞成「没有 Bearer」
// 再落到 403「logout identity is required/not verified」。
func TestSubjectRevocationUnavailableFailsClosed(t *testing.T) {
	inner := sso.NewMemoryStore()
	sessions := &countingSessionStore{MemoryStore: inner}
	verifier := &revocationUnavailableVerifier{}
	r := handler.NewSubjectResolver(sessions, verifier)

	// 无 Cookie（会话 Get 不会被调用）+ 伪造 X-User-ID：旧实现返回 403，
	// 新实现必须返回 503 且不产出 Subject。
	sub, apiErr := r.Resolve(reqWith("t_1", "u1", "", "opaque-token"), handler.SubjectSessionOrBearer)
	if apiErr == nil {
		t.Fatalf("revocation store failure must not produce a subject, got %+v", sub)
	}
	if apiErr.Code != response.CodeStateUnavailable || apiErr.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("apiErr = %+v, want %s/503", apiErr, response.CodeStateUnavailable)
	}
	if apiErr.Code == response.CodeForbidden {
		t.Fatal("infrastructure failure must not be folded into 403 forbidden")
	}
	if verifier.calls != 1 {
		t.Fatalf("verifier calls = %d, want 1", verifier.calls)
	}
	if sessions.gets != 0 {
		t.Fatalf("session store gets = %d, want 0（无 Cookie，不应有下游查询）", sessions.gets)
	}
}

// TestSubjectInvalidBearerStillTreatedAsNoBearer 守「其余错误语义不变」：
// 验签失败（非撤销故障）仍按「没有 Bearer」处理，不能一并升级成 503。
func TestSubjectInvalidBearerStillTreatedAsNoBearer(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	r := handler.NewSubjectResolver(nil, km)

	sub, apiErr := r.Resolve(reqWith("t_1", "u1", "", "garbage.token.here"), handler.SubjectSessionOrBearer)
	if apiErr == nil {
		t.Fatalf("invalid bearer must not authenticate, got %+v", sub)
	}
	if apiErr.Code != response.CodeForbidden {
		t.Fatalf("apiErr = %+v, want %s（验签失败仍走无 Bearer 语义）", apiErr, response.CodeForbidden)
	}
}
