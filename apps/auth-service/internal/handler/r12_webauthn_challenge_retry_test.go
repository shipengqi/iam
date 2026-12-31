package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// r12Publisher 是可注入失败的审计投递端，用于制造「判定完成后审计失败」。
type r12Publisher struct {
	mu     sync.Mutex
	err    error
	events int
}

func (p *r12Publisher) Publish(_ context.Context, _ string, _ mq.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return p.err
	}
	p.events++
	return nil
}

func (p *r12Publisher) setErr(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.err = err
}

// r12CredStore 在真实内存存储外包一层故障注入，并保持生产存储的不变式：
// 凭据集变更与账号凭据代际递增同事务。
type r12CredStore struct {
	*webauthn.MemoryCredentialStore
	users      *versionedWebAuthnUsers
	mu         sync.Mutex
	failSave   error
	failUpdate error
}

func (s *r12CredStore) Save(ctx context.Context, tenantID, userID string, cred *lib.Credential) error {
	s.mu.Lock()
	fail := s.failSave
	s.mu.Unlock()
	if fail != nil {
		return fail
	}
	if err := s.MemoryCredentialStore.Save(ctx, tenantID, userID, cred); err != nil {
		return err
	}
	s.users.bump()
	return nil
}

func (s *r12CredStore) Update(ctx context.Context, tenantID, userID string, cred *lib.Credential) error {
	s.mu.Lock()
	fail := s.failUpdate
	s.mu.Unlock()
	if fail != nil {
		return fail
	}
	return s.MemoryCredentialStore.Update(ctx, tenantID, userID, cred)
}

func (s *r12CredStore) Delete(ctx context.Context, tenantID, userID string, credentialID []byte) error {
	if err := s.MemoryCredentialStore.Delete(ctx, tenantID, userID, credentialID); err != nil {
		return err
	}
	s.users.bump()
	return nil
}

func (s *r12CredStore) setFailSave(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failSave = err
}

func (s *r12CredStore) setFailUpdate(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failUpdate = err
}

type r12Fixture struct {
	router     *handler.WebAuthnRouter
	users      *versionedWebAuthnUsers
	creds      *r12CredStore
	sessions   sso.Store
	challenges mfachallenge.Store
	pub        *r12Publisher
	va         *sharedPolicyAuthenticator
}

// newR12Fixture 装配「仅允许 WebAuthn 的强制 MFA 租户」：密码登录后进入受限事务，
// Passkey 断言与绑定都走真实的 manager + 挑战存储 + 审计链路。
func newR12Fixture(t *testing.T) *r12Fixture {
	t.Helper()
	users := &versionedWebAuthnUsers{user: domain.User{
		ID: "u1", TenantID: "t1", Username: "alice", Email: "alice@example.com",
		DisplayName: "Alice", Status: domain.AccountActive, CredentialVersion: 1, MFARequired: true,
	}}
	creds := &r12CredStore{MemoryCredentialStore: &webauthn.MemoryCredentialStore{}, users: users}
	sessions := sso.NewVersionedStore(sso.NewMemoryStore(), webauthnVersionChecker{users: users})
	challenges := mfachallenge.NewMemoryStore()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.RequireMFA = true
	cfg.Auth.AllowedMFAMethods = []string{domain.OrgMFAFactorWebAuthn}
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := webauthn.NewManager(webauthn.Config{
		RPID: "localhost", RPDisplayName: "IAM", RPOrigins: []string{"http://localhost:5173"},
	}, users, creds, webauthn.NewMemorySessionStore())
	if err != nil {
		t.Fatal(err)
	}
	pub := &r12Publisher{}
	completion := authcompletion.New(
		restrictedWAAuthority{users: users, allowed: []string{domain.OrgMFAFactorWebAuthn}}, challenges,
	).WithAuditor(notify.NewAuditor(pub))
	router := handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
		Surface: httpsurface.New(httpsurface.Deps{Admission: adm}), Manager: manager,
		Sessions: sessions, SessionIss: issuer,
		SelfService: testsupport.StubSelfService(sessions, issuer, completion, manager),
		Keys:        oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, "")),
		Completion:  completion, Challenges: challenges,
		Issuer: "https://auth.example.com", Limiter: ratelimit.NewNoop(),
	})
	return &r12Fixture{
		router: router, users: users, creds: creds, sessions: sessions,
		challenges: challenges, pub: pub, va: newSharedPolicyAuthenticator(t),
	}
}

func (f *r12Fixture) issue(t *testing.T, tenantID, userID string, version int64, purpose string, methods ...string) string {
	t.Helper()
	issued, err := f.challenges.IssueTransaction(context.Background(), mfachallenge.Challenge{
		TenantID: tenantID, UserID: userID, CredentialVersion: version,
		Purpose: purpose, Methods: methods, AuthTime: time.Now().UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return issued.Token
}

func (f *r12Fixture) post(t *testing.T, path, tenantID string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", tenantID)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func (f *r12Fixture) begin(t *testing.T, path, tenantID, token string) (string, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"mfa_token": token})
	w := f.post(t, path, tenantID, body)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: status=%d body=%s", path, w.Code, w.Body.String())
	}
	data := decodeEnvelope(t, w.Body.Bytes())
	var sessionID string
	if err := json.Unmarshal(data["session_id"], &sessionID); err != nil || sessionID == "" {
		t.Fatalf("%s: missing ceremony session: %s", path, w.Body.String())
	}
	var options struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(data["options"], &options); err != nil || options.Challenge == "" {
		t.Fatalf("%s: missing options challenge: %s err=%v", path, w.Body.String(), err)
	}
	return sessionID, options.Challenge
}

func (f *r12Fixture) finish(t *testing.T, path, tenantID, token, sessionID string, credential json.RawMessage) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"mfa_token": token, "session_id": sessionID, "credential": credential,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f.post(t, path, tenantID, body)
}

// retryDetails 断言响应是可续试错误并返回重签后的 token 与剩余次数。
func retryDetails(t *testing.T, w *httptest.ResponseRecorder, wantStatus int, wantLeft int) string {
	t.Helper()
	if w.Code != wantStatus {
		t.Fatalf("status=%d want=%d body=%s", w.Code, wantStatus, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	details, ok := env.Error.Details.(map[string]any)
	if !ok {
		t.Fatalf("details=%T body=%s", env.Error.Details, w.Body.String())
	}
	token, _ := details["mfa_token"].(string)
	if token == "" {
		t.Fatalf("missing retry mfa_token: %s", w.Body.String())
	}
	if details["attempts_left"] != float64(wantLeft) {
		t.Fatalf("attempts_left=%v want=%d body=%s", details["attempts_left"], wantLeft, w.Body.String())
	}
	return token
}

// enrollPasskey 通过受限绑定事务注册 f.va 的 Passkey，返回新会话与当前凭据代际。
func (f *r12Fixture) enrollPasskey(t *testing.T) (string, int64) {
	t.Helper()
	version := f.users.user.CredentialVersion
	token := f.issue(t, "t1", "u1", version, mfachallenge.PurposeEnroll, authn.MethodPassword)
	sessionID, challenge := f.begin(t, "/api/v1/webauthn/register/begin", "t1", token)
	w := f.finish(t, "/api/v1/webauthn/register/finish", "t1", token, sessionID,
		f.va.registrationResponse(challenge))
	if w.Code != http.StatusOK {
		t.Fatalf("enroll finish status=%d body=%s", w.Code, w.Body.String())
	}
	cookie := sessionCookie(t, w, "")
	assertSessionGeneration(t, f.sessions, cookie, version+1)
	return cookie, version + 1
}

// TestR12RecoveryRebindRetriesAfterWrongAttestation 覆盖恢复码重绑场景：
// 错误 attestation 不再销毁受限事务，重签后的 token 仍保留 purpose=enroll 与
// recovery 事实；用新 token 重试成功后交付的会话不含 recovery 方法且代际递增一次。
func TestR12RecoveryRebindRetriesAfterWrongAttestation(t *testing.T) {
	f := newR12Fixture(t)
	token := f.issue(t, "t1", "u1", 1, mfachallenge.PurposeEnroll,
		authn.MethodPassword, authn.MethodRecoveryCode)

	sessionID, _ := f.begin(t, "/api/v1/webauthn/register/begin", "t1", token)
	// 错误 attestation：400 且返回重签 token（尝试 0 -> 1）。
	bad := f.finish(t, "/api/v1/webauthn/register/finish", "t1", token, sessionID,
		json.RawMessage(`{"bad":true}`))
	next := retryDetails(t, bad, http.StatusBadRequest, mfachallenge.MaxAttempts-1)
	if next == token {
		t.Fatal("retry must issue a fresh token")
	}
	// 旧 token 已被消费，不能重放。
	if _, err := f.challenges.Inspect(context.Background(), token); !errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		t.Fatalf("old token inspect = %v, want ErrInvalidChallenge", err)
	}
	// 重签后的载荷仍为受限绑定并保留恢复码事实。
	peek, err := f.challenges.Inspect(context.Background(), next)
	if err != nil {
		t.Fatalf("reissued challenge unreadable: %v", err)
	}
	if peek.Purpose != mfachallenge.PurposeEnroll || !peek.Restricted() {
		t.Fatalf("reissued purpose = %q restricted=%v", peek.Purpose, peek.Restricted())
	}
	if !slices.Contains(peek.Methods, authn.MethodRecoveryCode) {
		t.Fatalf("reissued challenge lost recovery method: %v", peek.Methods)
	}

	// 用新 token 重新 begin + finish：绑定成功，交付完整会话。
	sessionID, challenge := f.begin(t, "/api/v1/webauthn/register/begin", "t1", next)
	w := f.finish(t, "/api/v1/webauthn/register/finish", "t1", next, sessionID,
		f.va.registrationResponse(challenge))
	if w.Code != http.StatusOK {
		t.Fatalf("retry finish status=%d body=%s", w.Code, w.Body.String())
	}
	cookie := sessionCookie(t, w, "")
	sess, err := f.sessions.Get(context.Background(), "t1", cookie)
	if err != nil {
		t.Fatal(err)
	}
	if sess.CredentialVersion != 2 {
		t.Fatalf("credential version = %d, want 2", sess.CredentialVersion)
	}
	if slices.Contains(sess.Methods, authn.MethodRecoveryCode) ||
		!slices.Contains(sess.Methods, authn.MethodWebAuthn) ||
		!slices.Contains(sess.Methods, authn.MethodPassword) {
		t.Fatalf("delivered methods = %v, want pwd+webauthn without recovery", sess.Methods)
	}
	// 交付成功后事务作废。
	if _, err := f.challenges.Inspect(context.Background(), next); !errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		t.Fatalf("delivered token inspect = %v, want ErrInvalidChallenge", err)
	}
}

// TestR12LoginFinishRetriesWrongAssertionUntilLimit 覆盖密码+安全密钥组合登录：
// 错误断言重签事务（上限内可续试），第 MaxAttempts 次失败作废且不再发放 token。
func TestR12LoginFinishRetriesWrongAssertionUntilLimit(t *testing.T) {
	f := newR12Fixture(t)
	_, version := f.enrollPasskey(t)

	token := f.issue(t, "t1", "u1", version, mfachallenge.PurposeLogin, authn.MethodPassword)
	sessionID, _ := f.begin(t, "/api/v1/webauthn/login/begin", "t1", token)
	// 用错误 challenge 生成断言：协议校验失败 -> 400 + 重签 token。
	bad := f.finish(t, "/api/v1/webauthn/login/finish", "t1", token, sessionID,
		f.va.assertionResponse("wrong-challenge", "u1"))
	next := retryDetails(t, bad, http.StatusBadRequest, mfachallenge.MaxAttempts-1)

	// 旧 token 已消费。
	if _, err := f.challenges.Inspect(context.Background(), token); !errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		t.Fatalf("old token inspect = %v, want ErrInvalidChallenge", err)
	}

	// 用重签 token 重新 begin + finish 成功。
	sessionID, challenge := f.begin(t, "/api/v1/webauthn/login/begin", "t1", next)
	w := f.finish(t, "/api/v1/webauthn/login/finish", "t1", next, sessionID,
		f.va.assertionResponse(challenge, "u1"))
	if w.Code != http.StatusOK {
		t.Fatalf("retry login finish status=%d body=%s", w.Code, w.Body.String())
	}
	cookie := sessionCookie(t, w, "")
	sess, err := f.sessions.Get(context.Background(), "t1", cookie)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(sess.Methods, authn.MethodPassword) || !slices.Contains(sess.Methods, authn.MethodWebAuthn) {
		t.Fatalf("methods = %v, want pwd+webauthn", sess.Methods)
	}

	// 连续错误断言：前 MaxAttempts-1 次各发新 token，最后一次作废且无 token。
	exhaust := f.issue(t, "t1", "u1", version, mfachallenge.PurposeLogin, authn.MethodPassword)
	seen := map[string]bool{exhaust: true}
	for i := 0; i < mfachallenge.MaxAttempts-1; i++ {
		ceremony, _ := f.begin(t, "/api/v1/webauthn/login/begin", "t1", exhaust)
		resp := f.finish(t, "/api/v1/webauthn/login/finish", "t1", exhaust, ceremony,
			f.va.assertionResponse("wrong-challenge", "u1"))
		nextToken := retryDetails(t, resp, http.StatusBadRequest, mfachallenge.MaxAttempts-i-1)
		if seen[nextToken] {
			t.Fatalf("attempt %d reused token", i)
		}
		seen[nextToken] = true
		exhaust = nextToken
	}
	ceremony, _ := f.begin(t, "/api/v1/webauthn/login/begin", "t1", exhaust)
	final := f.finish(t, "/api/v1/webauthn/login/finish", "t1", exhaust, ceremony,
		f.va.assertionResponse("wrong-challenge", "u1"))
	if final.Code != http.StatusUnauthorized {
		t.Fatalf("exhausted status=%d body=%s", final.Code, final.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(final.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeInvalidMFAChallenge {
		t.Fatalf("exhausted code=%q body=%s", env.Error.Code, final.Body.String())
	}
	if details, _ := env.Error.Details.(map[string]any); details != nil && details["mfa_token"] != nil {
		t.Fatalf("exhausted challenge must not hand out a retry token: %v", details)
	}
}

// TestR12WrongPurposeOrTenantDoesNotConsumeChallenge 覆盖跨租户与错目的 finish：
// 请求被拒绝但不得销毁合法持有人仍需要的待完成事务。
func TestR12WrongPurposeOrTenantDoesNotConsumeChallenge(t *testing.T) {
	f := newR12Fixture(t)
	_, version := f.enrollPasskey(t)

	// 1) 跨租户：t2 的登录事务用 t1 请求提交 -> 403，事务保留。
	foreign := f.issue(t, "t2", "u1", version, mfachallenge.PurposeLogin, authn.MethodPassword)
	resp := f.finish(t, "/api/v1/webauthn/login/finish", "t1", foreign, "sess",
		json.RawMessage(`{"bad":true}`))
	if resp.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant status=%d body=%s", resp.Code, resp.Body.String())
	}
	if _, err := f.challenges.Inspect(context.Background(), foreign); err != nil {
		t.Fatalf("cross-tenant rejection consumed challenge: %v", err)
	}

	// 2) 错目的：enroll 事务提交到 login/finish -> 401，事务保留。
	enrollToken := f.issue(t, "t1", "u1", version, mfachallenge.PurposeEnroll, authn.MethodPassword)
	resp = f.finish(t, "/api/v1/webauthn/login/finish", "t1", enrollToken, "sess",
		json.RawMessage(`{"bad":true}`))
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("wrong purpose at login status=%d body=%s", resp.Code, resp.Body.String())
	}
	if _, err := f.challenges.Inspect(context.Background(), enrollToken); err != nil {
		t.Fatalf("purpose mismatch consumed enroll challenge: %v", err)
	}

	// 3) 错目的：login 事务提交到 register/finish -> 401，事务保留。
	loginToken := f.issue(t, "t1", "u1", version, mfachallenge.PurposeLogin, authn.MethodPassword)
	resp = f.finish(t, "/api/v1/webauthn/register/finish", "t1", loginToken, "sess",
		json.RawMessage(`{"bad":true}`))
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("wrong purpose at register status=%d body=%s", resp.Code, resp.Body.String())
	}
	if _, err := f.challenges.Inspect(context.Background(), loginToken); err != nil {
		t.Fatalf("purpose mismatch consumed login challenge: %v", err)
	}

	// 4) 合法持有人仍能用未被销毁的 enroll 事务完成绑定（换一把未注册的凭据）。
	fresh := newSharedPolicyAuthenticator(t)
	sessionID, challenge := f.begin(t, "/api/v1/webauthn/register/begin", "t1", enrollToken)
	w := f.finish(t, "/api/v1/webauthn/register/finish", "t1", enrollToken, sessionID,
		fresh.registrationResponse(challenge))
	if w.Code != http.StatusOK {
		t.Fatalf("preserved enroll challenge unusable: status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestR12TransientFailureRetriesWithoutRestarting 覆盖基础设施临时故障：
// 存储故障返回 503 且附带重签 token；故障恢复后用新 token 重试成功，
// 无需重新输入密码或重新走恢复流程。
func TestR12TransientFailureRetriesWithoutRestarting(t *testing.T) {
	t.Run("login assertion update failure", func(t *testing.T) {
		f := newR12Fixture(t)
		_, version := f.enrollPasskey(t)
		token := f.issue(t, "t1", "u1", version, mfachallenge.PurposeLogin, authn.MethodPassword)
		sessionID, challenge := f.begin(t, "/api/v1/webauthn/login/begin", "t1", token)

		f.creds.setFailUpdate(errors.New("db down"))
		failed := f.finish(t, "/api/v1/webauthn/login/finish", "t1", token, sessionID,
			f.va.assertionResponse(challenge, "u1"))
		f.creds.setFailUpdate(nil)
		next := retryDetails(t, failed, http.StatusServiceUnavailable, mfachallenge.MaxAttempts-1)

		sessionID, challenge = f.begin(t, "/api/v1/webauthn/login/begin", "t1", next)
		w := f.finish(t, "/api/v1/webauthn/login/finish", "t1", next, sessionID,
			f.va.assertionResponse(challenge, "u1"))
		if w.Code != http.StatusOK {
			t.Fatalf("login retry after transient failure status=%d body=%s", w.Code, w.Body.String())
		}
		sessionCookie(t, w, "")
	})

	t.Run("enroll save failure", func(t *testing.T) {
		f := newR12Fixture(t)
		token := f.issue(t, "t1", "u1", 1, mfachallenge.PurposeEnroll, authn.MethodPassword)
		sessionID, challenge := f.begin(t, "/api/v1/webauthn/register/begin", "t1", token)

		f.creds.setFailSave(errors.New("db down"))
		failed := f.finish(t, "/api/v1/webauthn/register/finish", "t1", token, sessionID,
			f.va.registrationResponse(challenge))
		f.creds.setFailSave(nil)
		next := retryDetails(t, failed, http.StatusServiceUnavailable, mfachallenge.MaxAttempts-1)
		if creds, _ := f.creds.List(context.Background(), "t1", "u1"); len(creds) != 0 {
			t.Fatalf("failed save left %d credentials", len(creds))
		}

		sessionID, challenge = f.begin(t, "/api/v1/webauthn/register/begin", "t1", next)
		w := f.finish(t, "/api/v1/webauthn/register/finish", "t1", next, sessionID,
			f.va.registrationResponse(challenge))
		if w.Code != http.StatusOK {
			t.Fatalf("enroll retry after transient failure status=%d body=%s", w.Code, w.Body.String())
		}
		cookie := sessionCookie(t, w, "")
		assertSessionGeneration(t, f.sessions, cookie, 2)
	})
}

// TestR12SameTransactionRecoveryAfterAuditFailure 覆盖「判定 → MarkVerified →
// 审计 → 交付 → Clear」：审计失败时事务保留已验证事实，同一 token 重试只做交付，
// 不重新消费 WebAuthn 断言/attestation；交付后事务作废不可重放。
func TestR12SameTransactionRecoveryAfterAuditFailure(t *testing.T) {
	t.Run("login", func(t *testing.T) {
		f := newR12Fixture(t)
		_, version := f.enrollPasskey(t)
		token := f.issue(t, "t1", "u1", version, mfachallenge.PurposeLogin, authn.MethodPassword)
		sessionID, challenge := f.begin(t, "/api/v1/webauthn/login/begin", "t1", token)
		cred := f.va.assertionResponse(challenge, "u1")

		f.pub.mu.Lock()
		before := f.pub.events
		f.pub.mu.Unlock()
		f.pub.setErr(errors.New("outbox down"))
		failed := f.finish(t, "/api/v1/webauthn/login/finish", "t1", token, sessionID, cred)
		f.pub.setErr(nil)
		if failed.Code != http.StatusServiceUnavailable {
			t.Fatalf("audit failure status=%d body=%s", failed.Code, failed.Body.String())
		}

		// 同一 token + 同一请求重试：ceremony 已被消费，但已验证事实保留，只补交付。
		w := f.finish(t, "/api/v1/webauthn/login/finish", "t1", token, sessionID, cred)
		if w.Code != http.StatusOK {
			t.Fatalf("recovery retry status=%d body=%s", w.Code, w.Body.String())
		}
		sessionCookie(t, w, "")
		f.pub.mu.Lock()
		events := f.pub.events
		f.pub.mu.Unlock()
		if events != before+1 {
			t.Fatalf("audit events = %d, want %d", events, before+1)
		}
		// 交付成功后事务作废，不能再次重放。
		replay := f.finish(t, "/api/v1/webauthn/login/finish", "t1", token, sessionID, cred)
		if replay.Code != http.StatusUnauthorized {
			t.Fatalf("replay after delivery status=%d body=%s", replay.Code, replay.Body.String())
		}
	})

	t.Run("restricted enroll", func(t *testing.T) {
		f := newR12Fixture(t)
		token := f.issue(t, "t1", "u1", 1, mfachallenge.PurposeEnroll, authn.MethodPassword)
		sessionID, challenge := f.begin(t, "/api/v1/webauthn/register/begin", "t1", token)
		cred := f.va.registrationResponse(challenge)

		f.pub.setErr(errors.New("outbox down"))
		failed := f.finish(t, "/api/v1/webauthn/register/finish", "t1", token, sessionID, cred)
		f.pub.setErr(nil)
		if failed.Code != http.StatusServiceUnavailable {
			t.Fatalf("audit failure status=%d body=%s", failed.Code, failed.Body.String())
		}

		w := f.finish(t, "/api/v1/webauthn/register/finish", "t1", token, sessionID, cred)
		if w.Code != http.StatusOK {
			t.Fatalf("recovery retry status=%d body=%s", w.Code, w.Body.String())
		}
		cookie := sessionCookie(t, w, "")
		assertSessionGeneration(t, f.sessions, cookie, 2)
		if creds, _ := f.creds.List(context.Background(), "t1", "u1"); len(creds) != 1 {
			t.Fatalf("registered credentials = %d, want 1", len(creds))
		}
		replay := f.finish(t, "/api/v1/webauthn/register/finish", "t1", token, sessionID, cred)
		if replay.Code != http.StatusUnauthorized {
			t.Fatalf("replay after delivery status=%d body=%s", replay.Code, replay.Body.String())
		}
	})
}
