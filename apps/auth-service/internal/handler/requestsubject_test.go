package handler_test

import (
	"context"
	"errors"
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

// AUTH-10 的缺陷只在「存储真的坏了」时出现：MemoryStore 永远只返回
// ErrNoSession，因此复用 oidc_handler_test.go 的 failingSessionStore 注入
// 基础设施错误，才能看见 401/503 的混淆。

// nilSessionStore 模拟违反 Store 契约、缺失会话时返回 (nil, nil) 的 adapter。
type nilSessionStore struct{ *sso.MemoryStore }

func (s *nilSessionStore) Get(ctx context.Context, tenantID, sessionToken string) (*sso.Session, error) {
	return nil, nil
}

// TestSubjectSessionOnlyStoreOutageIs503 断言「无法读取会话状态」不等于「未登录」：
// Redis/DB 故障必须映射为 503 STATE_UNAVAILABLE，而不是 401 让调用方重新登录。
func TestSubjectSessionOnlyStoreOutageIs503(t *testing.T) {
	storeErr := errors.New("redis: connection refused")
	sessions := &failingSessionStore{MemoryStore: sso.NewMemoryStore(), getErr: storeErr}
	r := handler.NewSubjectResolver(sessions, nil)

	sub, apiErr := r.Resolve(reqWith("t_1", "", "cookie-token", ""), handler.SubjectSessionOnly)
	if apiErr == nil {
		t.Fatalf("store outage must not produce a subject, got %+v", sub)
	}
	if apiErr.Code != response.CodeStateUnavailable || apiErr.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("apiErr = %+v, want %s/503", apiErr, response.CodeStateUnavailable)
	}
	if !errors.Is(apiErr, storeErr) {
		t.Fatalf("apiErr cause = %v, want %v（根因必须保留给诊断）", apiErr.Cause, storeErr)
	}
	if sessions.gets != 1 {
		t.Fatalf("session store gets = %d, want 1", sessions.gets)
	}
}

// TestSubjectSessionOrBearerStoreOutageFailsClosed 断言登出策略也不吞存储故障：
// Cookie 会话状态无法确认时，不能借 Bearer 继续执行一次目标不确定的登出。
func TestSubjectSessionOrBearerStoreOutageFailsClosed(t *testing.T) {
	sessions := &failingSessionStore{MemoryStore: sso.NewMemoryStore(),
		getErr: errors.New("postgres: connection reset")}
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	token, err := km.Sign(oidc.TokenClaims{Audience: oidc.UserinfoAudience,
		Subject: "u1", TenantID: "t_1", SessionID: "handle-1", JTI: "jti-1",
		IssuedAt: time.Now().Unix(),
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	r := handler.NewSubjectResolver(sessions, km)

	// 即使 Bearer 完全有效，也不能在 Cookie 会话状态未知时放行登出。
	sub, apiErr := r.Resolve(reqWith("t_1", "", "cookie-token", token), handler.SubjectSessionOrBearer)
	if apiErr == nil {
		t.Fatalf("store outage must fail closed even with a valid bearer, got %+v", sub)
	}
	if apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("apiErr = %+v, want %s", apiErr, response.CodeStateUnavailable)
	}
}

// TestSubjectMissingSessionStays401 守住分流边界：真正的「没有会话」仍是 401，
// 包含 adapter 违约返回 (nil, nil) 的情况，不能被当成有效会话。
func TestSubjectMissingSessionStays401(t *testing.T) {
	expired := sso.NewMemoryStore()
	exp, err := expired.Create(domain.WithCredentialVersion(context.Background(), 1),
		"t_1", "u1", -time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		sessions sso.Store
		cookie   string
	}{
		{name: "unknown cookie", sessions: sso.NewMemoryStore(), cookie: "never-issued"},
		{name: "expired session", sessions: expired, cookie: exp.ID},
		{name: "adapter returns nil,nil", sessions: &nilSessionStore{MemoryStore: sso.NewMemoryStore()}, cookie: "opaque"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := handler.NewSubjectResolver(tc.sessions, nil)
			sub, apiErr := r.Resolve(reqWith("t_1", "", tc.cookie, ""), handler.SubjectSessionOnly)
			if apiErr == nil {
				t.Fatalf("missing session must not authenticate, got %+v", sub)
			}
			if apiErr.Code != response.CodeUnauthorized {
				t.Fatalf("apiErr = %+v, want %s", apiErr, response.CodeUnauthorized)
			}
		})
	}
}

// TestSubjectSessionOrBearerCookieOwnsLogoutTarget 是 AUTH-10 第 2 点的回归断言：
// Cookie 会话 + 同一用户的 Bearer（另一台设备）同时出现时，登出目标必须是
// Cookie 指向的会话，claims.sid 不得改写范围。
func TestSubjectSessionOrBearerCookieOwnsLogoutTarget(t *testing.T) {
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
	r := handler.NewSubjectResolver(sessions, km)

	sub, apiErr := r.Resolve(reqWith("t_1", "", sess.ID, token), handler.SubjectSessionOrBearer)
	if apiErr != nil {
		t.Fatalf("unexpected error: %v", apiErr)
	}
	if sub.Trust != handler.TrustSession {
		t.Fatalf("trust = %q, want %q", sub.Trust, handler.TrustSession)
	}
	if sub.SessionHandle != sess.Handle {
		t.Fatalf("SessionHandle = %q, want cookie session %q（Bearer 不得改写登出范围）",
			sub.SessionHandle, sess.Handle)
	}
	if sub.SessionHandle == other.Handle {
		t.Fatal("bearer claims.sid hijacked the logout target")
	}
	if sub.JTI != "" || sub.FamilyID != "" {
		t.Fatalf("token scope leaked into session subject: jti=%q family=%q", sub.JTI, sub.FamilyID)
	}
}

// TestSubjectSessionOrBearerRejectsConflictingBearer 断言两个凭证指向不同主体时
// 直接拒绝：既不用 Cookie 吞掉 Bearer，也不让 Bearer 改写 Cookie 会话。
func TestSubjectSessionOrBearerRejectsConflictingBearer(t *testing.T) {
	sessions := sso.NewMemoryStore()
	sess, err := sessions.Create(domain.WithCredentialVersion(context.Background(), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		subject  string
		tenantID string
	}{
		{name: "different user", subject: "u2", tenantID: "t_1"},
		{name: "different tenant", subject: "u1", tenantID: "t_other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := km.Sign(oidc.TokenClaims{Audience: oidc.UserinfoAudience,
				Subject: tc.subject, TenantID: tc.tenantID, SessionID: "handle-x",
				JTI: "jti-x", IssuedAt: time.Now().Unix(),
			}, 15*time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			r := handler.NewSubjectResolver(sessions, km)
			sub, apiErr := r.Resolve(reqWith("t_1", "", sess.ID, token), handler.SubjectSessionOrBearer)
			if apiErr == nil {
				t.Fatalf("conflicting credentials must be rejected, got %+v", sub)
			}
			if apiErr.Code != response.CodeForbidden {
				t.Fatalf("apiErr = %+v, want %s", apiErr, response.CodeForbidden)
			}
		})
	}
}
