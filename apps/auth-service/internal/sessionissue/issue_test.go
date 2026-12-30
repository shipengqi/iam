package sessionissue_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// countingStore 记录 Create 调用，并可注入失败。
type countingStore struct {
	*sso.MemoryStore
	creates   int
	err       error
	retireErr error
}

func (s *countingStore) Create(ctx context.Context, tenantID, userID string, ttl time.Duration) (*sso.Session, error) {
	if s.err != nil {
		return nil, s.err
	}
	s.creates++
	return s.MemoryStore.Create(ctx, tenantID, userID, ttl)
}

func (s *countingStore) DeleteByHandle(ctx context.Context, tenantID, handle string) error {
	if s.retireErr != nil {
		return s.retireErr
	}
	return s.MemoryStore.DeleteByHandle(ctx, tenantID, handle)
}

func newIssuer(t *testing.T, cfg domain.TenantConfig) (*sessionissue.Issuer, *countingStore, *tenantadmission.StubAdmission) {
	t.Helper()
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "cn-north-1", 1))
	store := &countingStore{MemoryStore: sso.NewMemoryStore()}
	issuer, err := sessionissue.New(adm, store)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return issuer, store, adm
}

// testSubject 构造一份最小可信认证事实（密码已通过）。
func testSubject(tenantID, userID string) authn.Context {
	return authn.NewContext(tenantID, userID, 1, time.Now().UTC(), authn.MethodPassword)
}

func apiCode(t *testing.T, err error) string {
	t.Helper()
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error is not *response.APIError: %v", err)
	}
	return apiErr.Code
}

func TestNewRequiresBothDependencies(t *testing.T) {
	if _, err := sessionissue.New(nil, sso.NewMemoryStore()); err == nil {
		t.Fatal("nil admission must be rejected at construction")
	}
	if _, err := sessionissue.New(tenantadmission.NewStubAdmission(), nil); err == nil {
		t.Fatal("nil session store must be rejected at construction")
	}
}

func TestAdmitRejectsMissingTenant(t *testing.T) {
	issuer, store, _ := newIssuer(t, domain.DefaultTenantConfig())
	if _, err := issuer.Admit(context.Background(), "  "); apiCode(t, err) != response.CodeTenantMissing {
		t.Fatalf("code = %v", err)
	}
	if store.creates != 0 {
		t.Fatal("no session must be created for a missing tenant")
	}
}

// TestAdmitPassesThroughAdmissionError 守护 fail-closed：准入拒绝必须原样上抛，
// 而不是被折成 500 或被「无租户」之类的兜底码替换。
func TestAdmitPassesThroughAdmissionError(t *testing.T) {
	issuer, store, adm := newIssuer(t, domain.DefaultTenantConfig())
	denial := response.NewAPIError(response.CodeForbidden, "tenant region mismatch", nil)
	adm.SetErr(denial)

	_, err := issuer.Admit(context.Background(), "t_1")
	if err != denial {
		t.Fatalf("error must be the exact admission error, got %v", err)
	}
	if store.creates != 0 {
		t.Fatal("no session on denied admission")
	}
}

// TestIssueRejectsTenantWithSSODisabled 守护 SSO 开关的唯一语义：
// 关闭 SSO 的租户仍可完成准入（认证能力存在），但绝不建立可复用的长期会话。
// 交付方式（一次性授权事务）由 Complete 决定，Issue 在这里必须 fail-closed。
func TestIssueRejectsTenantWithSSODisabled(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOEnabled = false
	issuer, store, _ := newIssuer(t, cfg)

	ticket, err := issuer.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatalf("Admit must not reject a tenant that merely disabled SSO: %v", err)
	}
	if ticket.SSOEnabled() {
		t.Fatal("ticket must carry the SSO switch")
	}
	if _, err := issuer.Issue(context.Background(), ticket, testSubject("t_1", "u1"), true); apiCode(t, err) != response.CodeForbidden {
		t.Fatalf("code = %v, want FORBIDDEN", err)
	}
	if store.creates != 0 {
		t.Fatal("no session when SSO is disabled")
	}
}

// TestIssueRequiresAdmittedTicket 是类型层不变式的运行时兜底：
// 零值 Ticket 无法通过 Admit 获得，这里证明即使硬造出来也不会签发会话。
func TestIssueRequiresAdmittedTicket(t *testing.T) {
	issuer, store, _ := newIssuer(t, domain.DefaultTenantConfig())
	if _, err := issuer.Issue(context.Background(), sessionissue.Ticket{}, testSubject("t_1", "u1"), true); apiCode(t, err) != response.CodeInternal {
		t.Fatalf("code = %v", err)
	}
	if store.creates != 0 {
		t.Fatal("zero ticket must not create a session")
	}
}

func TestIssueUsesAdmittedTTLAndCookieAttributes(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOSessionTTL = 900
	issuer, store, _ := newIssuer(t, cfg)

	ticket, err := issuer.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	issued, err := issuer.Issue(context.Background(), ticket, testSubject("t_1", "u1"), true)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	if store.creates != 1 {
		t.Fatalf("creates = %d, want 1", store.creates)
	}
	if issued.Session.TenantID != "t_1" || issued.Session.UserID != "u1" {
		t.Fatalf("session = %+v", issued.Session)
	}
	if got := issued.Session.ExpiresAt.Sub(issued.Session.CreatedAt); got != 900*time.Second {
		t.Fatalf("ttl = %v, want 15m（必须用已准入策略，而不是默认值）", got)
	}

	c := issued.Cookie()
	if c.Name != sessionissue.CookieName || c.Value != issued.Session.ID {
		t.Fatalf("cookie = %+v", c)
	}
	if !c.HttpOnly || c.Path != "/" || c.MaxAge != 900 {
		t.Fatalf("cookie attributes drifted: %+v", c)
	}
	if c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("SameSite = %v", c.SameSite)
	}
	if !c.Secure {
		t.Fatal("Secure must follow the transport flag")
	}

	plain, err := issuer.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	insecure, err := issuer.Issue(context.Background(), plain, testSubject("t_1", "u1"), false)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if insecure.Cookie().Secure {
		t.Fatal("Secure must be false on plain HTTP")
	}
}

func TestIssueMapsStoreFailureTo503(t *testing.T) {
	issuer, store, _ := newIssuer(t, domain.DefaultTenantConfig())
	store.err = errors.New("redis down")

	ticket, err := issuer.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	_, err = issuer.Issue(context.Background(), ticket, testSubject("t_1", "u1"), true)
	if apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("storage failure must be 503, got %v", err)
	}
}

// TestClearCookieMatchesIssueAttributes 守护登出与签发的属性一致：
// 旧实现登出只设 Name/Value/Path/MaxAge/HttpOnly，缺 Secure 与 SameSite。
func TestClearCookieMatchesIssueAttributes(t *testing.T) {
	w := httptest.NewRecorder()
	sessionissue.Clear(w, true)

	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected exactly one Set-Cookie, got %d", len(cookies))
	}
	clear := cookies[0]
	if clear.Name != sessionissue.CookieName || clear.Value != "" || clear.MaxAge != -1 {
		t.Fatalf("clear cookie = %+v", clear)
	}
	if !clear.HttpOnly || !clear.Secure || clear.SameSite != http.SameSiteLaxMode || clear.Path != "/" {
		t.Fatalf("clear cookie attributes drifted: %+v", clear)
	}
}

// TestAdmitPassesThroughUnavailable 守护 503 也原样透传（不只是 403）：
// 准入模块「无法确认可信状态」时返回 503，签发器不得改写成 500 或 400。
func TestAdmitPassesThroughUnavailable(t *testing.T) {
	issuer, store, adm := newIssuer(t, domain.DefaultTenantConfig())
	unavailable := response.NewAPIError(response.CodeStateUnavailable, "admission store unavailable", nil)
	adm.SetErr(unavailable)

	_, err := issuer.Admit(context.Background(), "t_1")
	if err != unavailable {
		t.Fatalf("error must be the exact admission error, got %v", err)
	}
	if store.creates != 0 {
		t.Fatal("no session when admission is unavailable")
	}
}

// TestAdmitTrimsTenant 守护租户归一化：header 带空白时，签发到会话里的租户必须是去空白后的值，
// 否则会话 key 与后续按租户查询会对不上。
func TestAdmitTrimsTenant(t *testing.T) {
	issuer, _, _ := newIssuer(t, domain.DefaultTenantConfig())
	ticket, err := issuer.Admit(context.Background(), "  t_1  ")
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	issued, err := issuer.Issue(context.Background(), ticket, testSubject("t_1", "u1"), false)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if issued.Session.TenantID != "t_1" {
		t.Fatalf("tenant = %q, want trimmed t_1", issued.Session.TenantID)
	}
}

// TestAdmitFallsBackToDefaultTTL 守护 ttl<=0 的兜底取默认 12h，而不是签发一个立即过期的会话。
func TestAdmitFallsBackToDefaultTTL(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.SSOSessionTTL = 0
	issuer, _, _ := newIssuer(t, cfg)

	ticket, err := issuer.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	issued, err := issuer.Issue(context.Background(), ticket, testSubject("t_1", "u1"), false)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	want := time.Duration(domain.DefaultTenantConfig().Auth.SSOSessionTTL) * time.Second
	if got := issued.Session.ExpiresAt.Sub(issued.Session.CreatedAt); got != want {
		t.Fatalf("ttl = %v, want %v", got, want)
	}
}

// TestIssuedCookieIsCopy 证明外部拿到的是属性副本，改它不会影响已构造的响应。
func TestIssuedCookieIsCopy(t *testing.T) {
	issuer, _, _ := newIssuer(t, domain.DefaultTenantConfig())
	ticket, err := issuer.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	issued, err := issuer.Issue(context.Background(), ticket, testSubject("t_1", "u1"), true)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	copied := issued.Cookie()
	copied.Secure = false
	copied.Name = "hijacked"

	w := httptest.NewRecorder()
	issued.Write(w)
	cookies := w.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected one cookie, got %d", len(cookies))
	}
	if cookies[0].Name != sessionissue.CookieName || !cookies[0].Secure {
		t.Fatalf("mutating the copy changed the real cookie: %+v", cookies[0])
	}
}

// TestRenewKeepsFactsAndRotatesToken 守护「凭据代际变化后重签会话」的语义：
// 沿用原会话的认证事实，只替换代际；新口令可用，旧口令立即作废。
func TestRenewKeepsFactsAndRotatesToken(t *testing.T) {
	issuer, store, _ := newIssuer(t, domain.DefaultTenantConfig())
	ctx := context.Background()
	base := testSubject("t_1", "u1")
	issued, err := issuer.Issue(ctx, mustAdmit(t, issuer), base, true)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	next := issued.Session.AuthContext()
	next.CredentialVersion = 7
	done, err := issuer.Renew(ctx, mustAdmit(t, issuer), issued.Session, next, true)
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if done.Session == nil {
		t.Fatal("renewal must deliver a reusable session")
	}
	renewed := done.Session.Session
	if renewed.CredentialVersion != 7 {
		t.Fatalf("generation = %d, want 7", renewed.CredentialVersion)
	}
	if renewed.UserID != "u1" || renewed.TenantID != "t_1" {
		t.Fatalf("subject drifted: %+v", renewed)
	}
	if !renewed.AuthTime.Equal(base.AuthTime) || len(renewed.Methods) != 1 || renewed.Methods[0] != authn.MethodPassword {
		t.Fatalf("original authentication facts were not preserved: %+v", renewed)
	}
	if renewed.ID == issued.Session.ID {
		t.Fatal("renewal must rotate the session token")
	}
	if _, err := store.Get(ctx, "t_1", issued.Session.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("previous session must be retired, got %v", err)
	}
	if _, err := store.Get(ctx, "t_1", renewed.ID); err != nil {
		t.Fatalf("renewed session must be usable: %v", err)
	}
}

func TestRenewAllowsMethodDowngradeAndRejectsEscalation(t *testing.T) {
	issuer, _, _ := newIssuer(t, domain.DefaultTenantConfig())
	ctx := context.Background()
	base := testSubject("t_1", "u1").Verified(authn.MethodTOTP, time.Now().UTC(), false)
	issued, err := issuer.Issue(ctx, mustAdmit(t, issuer), base, true)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// 降级：去掉已禁用的 TOTP 证据并递增代际允许。
	downgraded := issued.Session.AuthContext().Without(authn.MethodTOTP)
	downgraded.CredentialVersion = 3
	done, err := issuer.Renew(ctx, mustAdmit(t, issuer), issued.Session, downgraded, true)
	if err != nil {
		t.Fatalf("Renew downgrade: %v", err)
	}
	if done.Session.Session.AuthContext().Has(authn.MethodTOTP) {
		t.Fatal("disabled TOTP method remained in renewed session")
	}

	// 升级：新增原会话不存在的方法或把 UV 改为 true 必须拒绝。
	escalated := done.Session.Session.AuthContext().Verified(authn.MethodTOTP, time.Now().UTC(), true)
	escalated.CredentialVersion = 4
	if _, err := issuer.Renew(ctx, mustAdmit(t, issuer), done.Session.Session, escalated, true); apiCode(t, err) != response.CodeForbidden {
		t.Fatalf("escalated renew = %v, want FORBIDDEN", err)
	}
}

// TestRenewRejectsUntrustedInputs 守护 fail-closed：没有原会话、跨身份域、
// 或代际不可用时都不得签发，并且不会留下新会话。
func TestRenewRejectsUntrustedInputs(t *testing.T) {
	issuer, store, _ := newIssuer(t, domain.DefaultTenantConfig())
	ctx := context.Background()
	ticket := mustAdmit(t, issuer)
	authTime := time.Now().UTC()

	cases := []struct {
		name    string
		base    *sso.Session
		subject authn.Context
		want    string
	}{
		{"missing session", nil, authn.NewContext("t_1", "u1", 2, authTime, authn.MethodPassword), response.CodeUnauthorized},
		{"token-less session", &sso.Session{TenantID: "t_1", UserID: "u1", AuthTime: authTime, Methods: []string{authn.MethodPassword}}, authn.NewContext("t_1", "u1", 2, authTime, authn.MethodPassword), response.CodeUnauthorized},
		{"other identity domain", &sso.Session{ID: "x", TenantID: "t_2", UserID: "u1", AuthTime: authTime, Methods: []string{authn.MethodPassword}}, authn.NewContext("t_2", "u1", 2, authTime, authn.MethodPassword), response.CodeForbidden},
		{"unknown generation", &sso.Session{ID: "x", TenantID: "t_1", UserID: "u1", AuthTime: authTime, Methods: []string{authn.MethodPassword}}, authn.NewContext("t_1", "u1", 0, authTime, authn.MethodPassword), response.CodeUnauthorized},
		{"subject mismatch", &sso.Session{ID: "x", TenantID: "t_1", UserID: "u1", AuthTime: authTime, Methods: []string{authn.MethodPassword}}, authn.NewContext("t_1", "u2", 2, authTime, authn.MethodPassword), response.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := issuer.Renew(ctx, ticket, tc.base, tc.subject, true); apiCode(t, err) != tc.want {
				t.Fatalf("code = %v, want %s", err, tc.want)
			}
			if store.creates != 0 {
				t.Fatalf("creates = %d, want 0", store.creates)
			}
		})
	}
}

func mustAdmit(t *testing.T, issuer *sessionissue.Issuer) sessionissue.Ticket {
	t.Helper()
	ticket, err := issuer.Admit(context.Background(), "t_1")
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	return ticket
}

// TestRotateRetiresPreviousSession 守护 R14：step-up/确认重签必须轮换口令并回收
// 原会话记录，且只回收当前会话，不影响其他设备的会话。
func TestRotateRetiresPreviousSession(t *testing.T) {
	issuer, store, _ := newIssuer(t, domain.DefaultTenantConfig())
	ctx := context.Background()
	ticket := mustAdmit(t, issuer)
	base, err := issuer.Issue(ctx, ticket, testSubject("t_1", "u1"), true)
	if err != nil {
		t.Fatalf("Issue base: %v", err)
	}
	other, err := issuer.Issue(ctx, ticket, testSubject("t_1", "u1"), true)
	if err != nil {
		t.Fatalf("Issue other: %v", err)
	}
	upgraded := base.Session.AuthContext().Verified(authn.MethodTOTP, time.Now().UTC(), false)
	rotated, err := issuer.Rotate(ctx, ticket, base.Session, upgraded, true)
	if err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if rotated.Session.ID == base.Session.ID {
		t.Fatal("rotate must issue a new session token")
	}
	if !rotated.Session.AuthContext().Has(authn.MethodTOTP) {
		t.Fatalf("upgraded evidence lost: %+v", rotated.Session.Methods)
	}
	if _, err := store.Get(ctx, "t_1", base.Session.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("previous session must be retired, got %v", err)
	}
	if _, err := store.Get(ctx, "t_1", rotated.Session.ID); err != nil {
		t.Fatalf("rotated session must be usable: %v", err)
	}
	if _, err := store.Get(ctx, "t_1", other.Session.ID); err != nil {
		t.Fatalf("other device session must remain usable: %v", err)
	}
}

func TestRotateRejectsMismatchedSession(t *testing.T) {
	issuer, store, _ := newIssuer(t, domain.DefaultTenantConfig())
	ctx := context.Background()
	ticket := mustAdmit(t, issuer)
	authTime := time.Now().UTC()
	cases := []struct {
		name    string
		base    *sso.Session
		subject authn.Context
		want    string
	}{
		{"missing session", nil, authn.NewContext("t_1", "u1", 1, authTime, authn.MethodTOTP), response.CodeUnauthorized},
		{"identity-less session", &sso.Session{TenantID: "t_1", UserID: "u1"}, authn.NewContext("t_1", "u1", 1, authTime, authn.MethodTOTP), response.CodeUnauthorized},
		{"other identity domain", &sso.Session{ID: "x", TenantID: "t_2", UserID: "u1"}, authn.NewContext("t_2", "u1", 1, authTime, authn.MethodTOTP), response.CodeForbidden},
		{"subject mismatch", &sso.Session{ID: "x", TenantID: "t_1", UserID: "u1"}, authn.NewContext("t_1", "u2", 1, authTime, authn.MethodTOTP), response.CodeForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := issuer.Rotate(ctx, ticket, tc.base, tc.subject, true); apiCode(t, err) != tc.want {
				t.Fatalf("code = %v, want %s", err, tc.want)
			}
			if store.creates != 0 {
				t.Fatalf("creates = %d, want 0", store.creates)
			}
		})
	}
}

// TestRotateKeepsNewSessionWhenRetireFails 守护清理失败语义：新会话已签发，
// 旧会话回收失败只告警，不能把一次成功的补充认证变成错误响应。
func TestRotateKeepsNewSessionWhenRetireFails(t *testing.T) {
	issuer, store, _ := newIssuer(t, domain.DefaultTenantConfig())
	ctx := context.Background()
	ticket := mustAdmit(t, issuer)
	base, err := issuer.Issue(ctx, ticket, testSubject("t_1", "u1"), true)
	if err != nil {
		t.Fatalf("Issue base: %v", err)
	}
	store.retireErr = errors.New("redis down")
	upgraded := base.Session.AuthContext().Verified(authn.MethodTOTP, time.Now().UTC(), false)
	rotated, err := issuer.Rotate(ctx, ticket, base.Session, upgraded, true)
	if err != nil {
		t.Fatalf("rotate must not fail when cleanup fails: %v", err)
	}
	if _, err := store.Get(ctx, "t_1", rotated.Session.ID); err != nil {
		t.Fatalf("rotated session must remain usable: %v", err)
	}
}
