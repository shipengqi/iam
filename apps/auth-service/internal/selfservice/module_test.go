package selfservice_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion/completiontest"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	waweb "github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
)

type stubUserStore struct {
	users map[string]*domain.User
	err   error
}

func (s *stubUserStore) GetByID(_ context.Context, id string) (*domain.User, error) {
	if s.err != nil {
		return nil, s.err
	}
	u, ok := s.users[id]
	if !ok {
		return nil, usecase.ErrUserNotFound
	}
	cp := *u
	return &cp, nil
}

func (s *stubUserStore) UpdatePasswordWithHistory(_ context.Context, _, userID, _, newHash string, _ int) error {
	if s.err != nil {
		return s.err
	}
	u, ok := s.users[userID]
	if !ok {
		return usecase.ErrUserNotFound
	}
	u.PasswordHash = newHash
	u.CredentialVersion++
	return nil
}

type stubPolicy struct {
	tenantRequireMFA bool
	allowed          []string
	factors          authn.Factors
	err              error
}

func (p *stubPolicy) Decide(_ context.Context, subject authn.Context, userMFARequired bool) (authn.Decision, error) {
	if p.err != nil {
		return authn.Decision{}, p.err
	}
	return authn.Evaluate(subject, authn.Requirement{
		RequireMFA: userMFARequired || p.tenantRequireMFA,
	}, p.factors), nil
}

type stubPasskeys struct {
	creds       map[string]waweb.CredentialInfo
	users       *stubUserStore
	beginCalls  int
	finishCalls int
	beginErr    error
	finishErr   error
}

func (p *stubPasskeys) ListCredentials(_ context.Context, _, _ string) ([]waweb.CredentialInfo, error) {
	out := make([]waweb.CredentialInfo, 0, len(p.creds))
	for _, c := range p.creds {
		out = append(out, c)
	}
	return out, nil
}

func (p *stubPasskeys) DeleteCredential(_ context.Context, _, userID string, credentialID []byte) (int64, error) {
	k := base64.RawURLEncoding.EncodeToString(credentialID)
	if _, ok := p.creds[k]; !ok {
		return 0, waweb.ErrNotFound
	}
	delete(p.creds, k)
	u := p.users.users[userID]
	u.CredentialVersion++
	return u.CredentialVersion, nil
}

func (p *stubPasskeys) BeginRegistration(_ context.Context, _, _ string) (any, string, error) {
	p.beginCalls++
	if p.beginErr != nil {
		return nil, "", p.beginErr
	}
	return map[string]any{"challenge": "stub-challenge"}, "stub-ceremony", nil
}

func (p *stubPasskeys) FinishRegistration(_ context.Context, _, userID, sessionID string, response json.RawMessage) (int64, error) {
	p.finishCalls++
	if p.finishErr != nil {
		return 0, p.finishErr
	}
	if sessionID != "stub-ceremony" || len(response) == 0 {
		return 0, waweb.ErrSessionInvalid
	}
	p.creds["registered-credential"] = waweb.CredentialInfo{CredentialID: "registered-credential"}
	u := p.users.users[userID]
	u.CredentialVersion++
	return u.CredentialVersion, nil
}

type stubIdentities struct {
	has bool
	err error
}

func (s *stubIdentities) HasActiveIdentity(context.Context, string, string) (bool, error) {
	return s.has, s.err
}

type fixture struct {
	mod        *selfservice.Module
	users      *stubUserStore
	policy     *stubPolicy
	mfaStore   *mfa.MemoryStore
	mfaMgr     *mfa.Manager
	passkeys   *stubPasskeys
	identities *stubIdentities
	challenges mfachallenge.Store
	tx         *selfservice.MemoryTransactions
	sessions   *sso.MemoryStore
	issuer     *sessionissue.Issuer
	limiter    *ratelimit.Limiter
	redis      *miniredis.Miniredis
	lockouts   *lockout.Service
	now        time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	return newFixtureWith(t, nil)
}

func newFixtureWith(t *testing.T, wrap func(*sso.MemoryStore, *stubUserStore) sso.Store) *fixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	hash, err := passwordhash.Default().Hash("Str0ng!Pass1")
	if err != nil {
		t.Fatal(err)
	}
	users := &stubUserStore{users: map[string]*domain.User{
		"u1": {
			ID:                "u1",
			TenantID:          "t1",
			Username:          "alice",
			Email:             "alice@example.com",
			PasswordHash:      hash,
			Status:            domain.AccountActive,
			CredentialVersion: 1,
		},
	}}
	policy := &stubPolicy{factors: authn.Factors{Password: true, TOTP: true}}
	mfaStore := mfa.NewMemoryStore()
	mfaMgr := mfa.NewManager("IAM", mfaStore)
	passkeys := &stubPasskeys{creds: map[string]waweb.CredentialInfo{}, users: users}
	identities := &stubIdentities{}
	tx := selfservice.NewMemoryTransactions(notify.NewAuditor(&notify.NoopQueue{}), nil)
	sessions := sso.NewMemoryStore()
	adm := tenantadmission.NewStubAdmission()
	var sessionStore sso.Store = sessions
	if wrap != nil {
		sessionStore = wrap(sessions, users)
	}
	issuer, err := sessionissue.New(adm, sessionStore)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	rdb := redis.NewClient(&redis.Options{Addr: srv.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	limiter := ratelimit.New(rdb, nil)
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)

	f := &fixture{
		users: users, policy: policy, mfaStore: mfaStore, mfaMgr: mfaMgr,
		passkeys: passkeys, identities: identities, tx: tx, sessions: sessions,
		issuer: issuer, limiter: limiter, redis: srv, lockouts: lock, now: now,
		challenges: mfachallenge.NewMemoryStore(),
	}
	f.mod = selfservice.New(selfservice.Deps{
		Admission:       adm,
		Policy:          policy,
		Users:           users,
		PasswordHistory: passwordhistory.New(passwordhistory.NewMemoryStore()),
		MFA:             mfaMgr,
		Passkeys:        passkeys,
		Identities:      identities,
		Transactions:    tx,
		Sessions:        sessionStore,
		SessionIss:      issuer,
		Limiter:         limiter,
		Completion:      authcompletion.New(fixtureAuthority{f}, f.challenges),
		Lockouts:        lock,
		Brands:          tenantbranding.StaticReader{Config: tenantbranding.Default("t1")},
		Renderer:        mail.NewTemplateRenderer(),
		Now:             func() time.Time { return f.now },
	})
	return f
}

func (f *fixture) createSession(t *testing.T, authTime time.Time, methods ...string) *sso.Session {
	t.Helper()
	u := f.users.users["u1"]
	ac := authn.NewContext("t1", "u1", u.CredentialVersion, authTime, methods[0])
	for _, m := range methods[1:] {
		ac = ac.Verified(m, authTime, false)
	}
	ctx := domain.WithCredentialVersion(authn.WithContext(context.Background(), ac), u.CredentialVersion)
	sess, err := f.sessions.Create(ctx, "t1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func apiCode(t *testing.T, err error) string {
	t.Helper()
	var api *response.APIError
	if !errors.As(err, &api) {
		t.Fatalf("expected APIError, got %T: %v", err, err)
	}
	return api.Code
}

func TestMFAStatusReflectsAuthoritativeUserMFARequiredAndFailsClosed(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	enr, err := f.mfaMgr.Enroll(ctx, "t1", "u1", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	code, _ := totp.GenerateCode(enr.Secret, time.Now())
	if err := f.mfaMgr.Confirm(ctx, "t1", "u1", code); err != nil {
		t.Fatal(err)
	}
	f.users.users["u1"].MFARequired = true
	f.users.users["u1"].CredentialVersion = 2

	// 即使当前会话本身已包含 MethodTOTP，MFAStatus 也必须反映 User.MFARequired=true。
	sess := f.createSession(t, f.now, authn.MethodPassword, authn.MethodTOTP)
	st, err := f.mod.MFAStatus(ctx, sess)
	if err != nil {
		t.Fatalf("MFAStatus: %v", err)
	}
	if !st.TOTPEnabled || !st.MFARequired || st.RecoveryCodesRemaining != 10 {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 策略读取故障必须 fail-closed 503，绝不静默返回 mfa_required=false。
	f.policy.err = response.NewAPIError(response.CodeStateUnavailable, "policy store down", nil)
	if _, err := f.mod.MFAStatus(ctx, sess); apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("expected 503 on policy failure, got %v", err)
	}
}

func TestDisableTOTPChecksPolicyBeforeConsumeAuditsAndRetiresOldSession(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	enr, err := f.mfaMgr.Enroll(ctx, "t1", "u1", "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	c0, _ := totp.GenerateCode(enr.Secret, time.Now().Add(-30*time.Second))
	if err := f.mfaMgr.Confirm(ctx, "t1", "u1", c0); err != nil {
		t.Fatal(err)
	}
	f.users.users["u1"].MFARequired = true
	f.users.users["u1"].CredentialVersion = 2
	sess := f.createSession(t, f.now, authn.MethodPassword, authn.MethodTOTP)

	// 1) 租户强制 MFA 且无其它因子：返回 409 且不得消费当前 TOTP 时间步。
	f.policy.tenantRequireMFA = true
	c1, _ := totp.GenerateCode(enr.Secret, time.Now())
	if _, err := f.mod.DisableTOTP(ctx, sess, c1, true); apiCode(t, err) != response.CodeConflict {
		t.Fatalf("mandatory MFA disable: got %v, want CONFLICT", err)
	}
	if len(f.tx.Events) != 0 {
		t.Fatalf("rejected disable emitted audit: %+v", f.tx.Events)
	}

	// 2) 租户政策变为可选后，同一时间步 c1 仍可验证通过（证明刚才没有被提前消费），
	// 且清除自选 mfa_required、记录持久审计、轮换并作废旧会话、不改写 last_login_at。
	f.policy.tenantRequireMFA = false
	done, err := f.mod.DisableTOTP(ctx, sess, c1, true)
	if err != nil {
		t.Fatalf("optional MFA disable with unconsumed code: %v", err)
	}
	if done.Session == nil {
		t.Fatal("expected renewed session")
	}
	if f.mfaStore.MFARequired("t1", "u1") {
		t.Fatal("self-opted mfa_required should be cleared when disabling last factor under optional policy")
	}
	if done.Session.Session.AuthContext().Has(authn.MethodTOTP) {
		t.Fatal("renewed session must strip disabled TOTP method")
	}
	if done.Session.Session.ID == sess.ID {
		t.Fatal("session token must rotate")
	}
	if _, err := f.sessions.Get(ctx, "t1", sess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("old session must be retired, got %v", err)
	}
	if f.users.users["u1"].LastLoginAt != nil {
		t.Fatal("disable TOTP must not mutate last_login_at")
	}
	if len(f.tx.Events) != 1 || f.tx.Events[0].Action != "account.mfa_disabled" {
		t.Fatalf("audit events = %+v, want account.mfa_disabled", f.tx.Events)
	}
}

func TestRegenerateRecoveryCodesAuditsAndRespectsStepUpBudget(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	enr, _ := f.mfaMgr.Enroll(ctx, "t1", "u1", "alice@example.com")
	c0, _ := totp.GenerateCode(enr.Secret, time.Now().Add(-30*time.Second))
	if err := f.mfaMgr.Confirm(ctx, "t1", "u1", c0); err != nil {
		t.Fatal(err)
	}
	sess := f.createSession(t, f.now, authn.MethodPassword, authn.MethodTOTP)

	// 限流命中直接返回 429
	f.exhaustBudget(t)
	c1, _ := totp.GenerateCode(enr.Secret, time.Now())
	if _, err := f.mod.RegenerateRecoveryCodes(ctx, sess, c1); apiCode(t, err) != response.CodeTooManyRequests {
		t.Fatalf("expected 429, got %v", err)
	}
	f.redis.FastForward(16 * time.Minute)

	codes, err := f.mod.RegenerateRecoveryCodes(ctx, sess, c1)
	if err != nil || len(codes) != 10 {
		t.Fatalf("regenerate = %d, err=%v", len(codes), err)
	}
	if len(f.tx.Events) != 1 || f.tx.Events[0].Action != "account.mfa_recovery_codes_regenerated" {
		t.Fatalf("audit events = %+v", f.tx.Events)
	}
}

func TestChangePasswordCommitsAuditNotificationPrunesOtherDevicesAndClearsLockout(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	callerSess := f.createSession(t, f.now, authn.MethodPassword)
	otherDevice := f.createSession(t, f.now, authn.MethodPassword)

	// 先锁死该账号，验证改密后自动清除锁定。
	acctKey := lockout.UserKey("t1", "u1")
	lp := lockout.DefaultPolicy()
	for i := 0; i < lp.MaxFailures+1; i++ {
		_, _, _ = f.lockouts.RecordFailure(ctx, acctKey, lp)
	}

	done, err := f.mod.ChangePassword(ctx, callerSess, "Str0ng!Pass1", "N3w!Str0ngPass2", true)
	if err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if done.Session == nil || done.Session.Session.CredentialVersion != 2 {
		t.Fatalf("unexpected renewed session: %+v", done.Session)
	}
	// 旧调用方会话与其他设备会话都已失效，新会话可用。
	if _, err := f.sessions.Get(ctx, "t1", callerSess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("caller old session still present: %v", err)
	}
	if _, err := f.sessions.Get(ctx, "t1", otherDevice.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("other device session still present: %v", err)
	}
	if _, err := f.sessions.Get(ctx, "t1", done.Session.Session.ID); err != nil {
		t.Fatalf("renewed session missing: %v", err)
	}
	if st, err := f.lockouts.Check(ctx, acctKey); err != nil || st.Locked {
		t.Fatalf("lockout was not cleared after password change: %+v, err=%v", st, err)
	}
	if f.users.users["u1"].LastLoginAt != nil {
		t.Fatal("password change must not mutate last_login_at")
	}
	if len(f.tx.Events) != 1 || f.tx.Events[0].Action != "account.password_changed" {
		t.Fatalf("audit events = %+v", f.tx.Events)
	}
	if len(f.tx.Notes) != 1 {
		t.Fatalf("expected 1 queued password_changed notification, got %d", len(f.tx.Notes))
	}
}

type userVersionChecker struct{ users *stubUserStore }

func (c userVersionChecker) Check(_ context.Context, _, uid string, version int64) error {
	u, ok := c.users.users[uid]
	if !ok || u.CredentialVersion != version {
		return credentialstate.ErrInvalid
	}
	return nil
}

// R06 回归：生产装配注入 versionedStore，展示列表会过滤旧代际会话；
// 改密后的清理必须走专用旧代际清理能力，真正删除旧会话记录。
func TestChangePasswordDeletesStaleGenerationThroughVersionedStore(t *testing.T) {
	f := newFixtureWith(t, func(base *sso.MemoryStore, users *stubUserStore) sso.Store {
		return sso.NewVersionedStore(base, userVersionChecker{users: users})
	})
	ctx := context.Background()

	callerSess := f.createSession(t, f.now, authn.MethodPassword)
	otherDevice := f.createSession(t, f.now, authn.MethodPassword)
	// 模拟改密提交后、清理前并发建立的新代际登录：必须保留。
	ac := authn.NewContext("t1", "u1", 2, f.now, authn.MethodPassword)
	fresh, err := f.sessions.Create(domain.WithCredentialVersion(authn.WithContext(ctx, ac), 2), "t1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	done, err := f.mod.ChangePassword(ctx, callerSess, "Str0ng!Pass1", "N3w!Str0ngPass2", true)
	if err != nil {
		t.Fatalf("ChangePassword: %v", err)
	}
	if _, err := f.sessions.Get(ctx, "t1", otherDevice.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale other-device session survived cleanup: %v", err)
	}
	if _, err := f.sessions.GetByHandle(ctx, "t1", otherDevice.Handle); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("stale session handle survived cleanup: %v", err)
	}
	if _, err := f.sessions.Get(ctx, "t1", fresh.ID); err != nil {
		t.Fatalf("fresh same-generation session was removed: %v", err)
	}
	if _, err := f.sessions.Get(ctx, "t1", done.Session.Session.ID); err != nil {
		t.Fatalf("renewed session missing: %v", err)
	}
	list, err := f.sessions.ListByUser(ctx, "t1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("remaining raw sessions = %d, want renewed + fresh", len(list))
	}
}

func TestDeletePasskeyEnforcesRecentAuthMandatoryMFAAndLastLoginMethod(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	credID := []byte("passkey-id-1")
	credKey := base64.RawURLEncoding.EncodeToString(credID)
	f.passkeys.creds[credKey] = waweb.CredentialInfo{CredentialID: credKey}
	f.policy.factors = authn.Factors{Password: true, WebAuthn: true}

	// 1) 会话认证超过 15 分钟必须返回 401 reauthentication_required。
	staleSess := f.createSession(t, f.now.Add(-20*time.Minute), authn.MethodPassword, authn.MethodWebAuthn)
	if _, err := f.mod.DeletePasskey(ctx, staleSess, credID, true); apiCode(t, err) != response.CodeUnauthorized {
		t.Fatalf("stale session delete: got %v, want UNAUTHORIZED", err)
	}

	// 2) User.MFARequired=true 且无其它因子：删除最后一把 Passkey 返回 409（不自动关闭 mfa_required）。
	f.users.users["u1"].MFARequired = true
	freshSess := f.createSession(t, f.now, authn.MethodPassword, authn.MethodWebAuthn)
	if _, err := f.mod.DeletePasskey(ctx, freshSess, credID, true); apiCode(t, err) != response.CodeConflict {
		t.Fatalf("mandatory MFA last passkey delete: got %v, want CONFLICT", err)
	}
	if len(f.passkeys.creds) != 1 {
		t.Fatal("blocked passkey delete mutated credential store")
	}

	// 3) 无密码且无联邦绑定：不能移除最后一种可用登录方式（ADR-0009）。
	f.users.users["u1"].MFARequired = false
	savedHash := f.users.users["u1"].PasswordHash
	f.users.users["u1"].PasswordHash = ""
	f.identities.has = false
	if _, err := f.mod.DeletePasskey(ctx, freshSess, credID, true); apiCode(t, err) != response.CodeConflict {
		t.Fatalf("last login method delete: got %v, want CONFLICT", err)
	}

	// 4) 联邦查询不可用必须 fail-closed 503。
	f.identities.err = errors.New("db unreachable")
	if _, err := f.mod.DeletePasskey(ctx, freshSess, credID, true); apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("identity store error: got %v, want 503", err)
	}
	f.identities.err = nil

	// 5) 恢复密码后允许删除，提交持久审计并轮换会话（剥离已删 WebAuthn 方法）。
	f.users.users["u1"].PasswordHash = savedHash
	done, err := f.mod.DeletePasskey(ctx, freshSess, credID, true)
	if err != nil {
		t.Fatalf("DeletePasskey: %v", err)
	}
	if done.Session == nil || done.Session.Session.CredentialVersion != 2 {
		t.Fatalf("unexpected renewed session: %+v", done.Session)
	}
	if done.Session.Session.AuthContext().Has(authn.MethodWebAuthn) {
		t.Fatal("renewed session retained removed WebAuthn method")
	}
	if _, err := f.sessions.Get(ctx, "t1", freshSess.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("old session not retired: %v", err)
	}
	if len(f.tx.Events) != 1 || f.tx.Events[0].Action != "webauthn.credential_deleted" {
		t.Fatalf("audit events = %+v", f.tx.Events)
	}
}

func TestRegisterPasskeyEnforcesRecentAuthBudgetAndAtomicAudit(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	// 1) 超过近期认证窗口：begin 与 finish 都必须拒绝，且不能创建仪式或写凭据。
	stale := f.createSession(t, f.now.Add(-20*time.Minute), authn.MethodPassword)
	if _, _, err := f.mod.BeginPasskeyRegistration(ctx, stale); apiCode(t, err) != response.CodeUnauthorized {
		t.Fatalf("stale begin: got %v, want UNAUTHORIZED", err)
	}
	if _, err := f.mod.FinishPasskeyRegistration(ctx, stale, "stub-ceremony", json.RawMessage(`{"id":"x"}`), true); apiCode(t, err) != response.CodeUnauthorized {
		t.Fatalf("stale finish: got %v, want UNAUTHORIZED", err)
	}
	if f.passkeys.beginCalls != 0 || f.passkeys.finishCalls != 0 {
		t.Fatalf("stale auth reached passkey manager: begin=%d finish=%d", f.passkeys.beginCalls, f.passkeys.finishCalls)
	}

	// 2) 用户级步进预算耗尽时两阶段都返回 429。
	fresh := f.createSession(t, f.now, authn.MethodPassword)
	f.exhaustBudget(t)
	if _, _, err := f.mod.BeginPasskeyRegistration(ctx, fresh); apiCode(t, err) != response.CodeTooManyRequests {
		t.Fatalf("budget begin: got %v, want 429", err)
	}
	if _, err := f.mod.FinishPasskeyRegistration(ctx, fresh, "stub-ceremony", json.RawMessage(`{"id":"x"}`), true); apiCode(t, err) != response.CodeTooManyRequests {
		t.Fatalf("budget finish: got %v, want 429", err)
	}
	f.redis.FastForward(16 * time.Minute)

	// 3) 审计写入失败：凭据不得落库，不能留下无审计的认证器变更。
	options, ceremony, err := f.mod.BeginPasskeyRegistration(ctx, fresh)
	if err != nil || options == nil || ceremony == "" {
		t.Fatalf("begin: options=%v ceremony=%q err=%v", options, ceremony, err)
	}
	f.tx.FailAudit = response.NewAPIError(response.CodeStateUnavailable, "audit write failed", nil)
	if _, err := f.mod.FinishPasskeyRegistration(ctx, fresh, ceremony, json.RawMessage(`{"id":"x"}`), true); apiCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("audit failure finish: got %v, want 503", err)
	}
	if len(f.passkeys.creds) != 0 || len(f.tx.Events) != 0 {
		t.Fatalf("audit failure leaked credential or audit: creds=%v events=%v", f.passkeys.creds, f.tx.Events)
	}
	f.tx.FailAudit = nil

	// 4) 正常注册：凭据写入与注册审计同事务，随后轮换会话到新代际并作废旧口令。
	done, err := f.mod.FinishPasskeyRegistration(ctx, fresh, ceremony, json.RawMessage(`{"id":"x"}`), true)
	if err != nil {
		t.Fatalf("FinishPasskeyRegistration: %v", err)
	}
	if done.Session == nil || done.Session.Session.CredentialVersion != 2 {
		t.Fatalf("unexpected renewed session: %+v", done.Session)
	}
	if len(f.passkeys.creds) != 1 {
		t.Fatalf("credential not saved: %v", f.passkeys.creds)
	}
	if len(f.tx.Events) != 1 || f.tx.Events[0].Action != "webauthn.credential_registered" {
		t.Fatalf("audit events = %+v, want webauthn.credential_registered", f.tx.Events)
	}
	if _, err := f.sessions.Get(ctx, "t1", fresh.ID); !errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("old session not retired: %v", err)
	}
}

func TestGormSelfServiceAtomicAudit(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	userStore := usecase.NewGormUserStore(store)
	mfaStore, err := mfa.NewGormSecretStore(store, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	mfaMgr := mfa.NewManager("IAM", mfaStore)
	sessions := sso.NewMemoryStore()
	adm := tenantadmission.NewStubAdmission()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	mod := selfservice.New(selfservice.Deps{
		Admission:       adm,
		Policy:          &stubPolicy{factors: authn.Factors{Password: true, TOTP: true}},
		Users:           userStore,
		PasswordHistory: passwordhistory.New(passwordhistory.NewGormStore(store)),
		MFA:             mfaMgr,
		Identities:      selfservice.NewGormIdentityPresence(store),
		Transactions:    selfservice.NewGormTransactions(store),
		Sessions:        sessions,
		SessionIss:      issuer,
		Limiter:         ratelimit.NewNoop(),
		Completion:      completiontest.New(userStore.GetByID, adm),
	})

	enr, err := mfaMgr.Enroll(ctx, tid, uid, "alice@example.com")
	if err != nil {
		t.Fatal(err)
	}
	c0, _ := totp.GenerateCode(enr.Secret, time.Now().Add(-30*time.Second))
	if err := mfaMgr.Confirm(ctx, tid, uid, c0); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	ac := authn.NewContext(tid, uid, 2, now, authn.MethodPassword).Verified(authn.MethodTOTP, now, false)
	sess, err := sessions.Create(domain.WithCredentialVersion(authn.WithContext(ctx, ac), 2), tid, uid, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	c1, _ := totp.GenerateCode(enr.Secret, time.Now())
	if _, err := mod.DisableTOTP(ctx, sess, c1, true); err != nil {
		t.Fatalf("DisableTOTP: %v", err)
	}
	var outboxCount int64
	if err := gdb.Model(&uow.Outbox{}).Where("tenant_id = ? AND topic = ?", tid, "audit").Count(&outboxCount).Error; err != nil {
		t.Fatal(err)
	}
	if outboxCount == 0 {
		t.Fatal("expected durable audit outbox event from DisableTOTP")
	}
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil {
		t.Fatal(err)
	}
	if user.MFARequired {
		t.Fatal("expected self-opted mfa_required cleared in DB after optional-policy DisableTOTP")
	}
}

type fixtureAuthority struct{ f *fixture }

func (a fixtureAuthority) UserByID(ctx context.Context, id string) (*domain.User, error) {
	u, err := a.f.users.GetByID(ctx, id)
	if err == nil && u != nil {
		if v := a.f.mfaStore.CredentialVersion(u.TenantID, id); v > u.CredentialVersion {
			u.CredentialVersion = v
		}
	}
	return u, err
}
func (a fixtureAuthority) Decide(ctx context.Context, c authn.Context, required bool) (authn.Decision, error) {
	return a.f.policy.Decide(ctx, c, required)
}
func (a fixtureAuthority) AllowedFactors(context.Context, string, string) ([]string, error) {
	if a.f.policy.err != nil {
		return nil, a.f.policy.err
	}
	if a.f.policy.allowed != nil {
		return a.f.policy.allowed, nil
	}
	return []string{domain.OrgMFAFactorTOTP, domain.OrgMFAFactorWebAuthn}, nil
}
func (fixtureAuthority) RecordLoginOnComplete(context.Context, string, time.Time) error { return nil }
func (f *fixture) exhaustBudget(t *testing.T) {
	t.Helper()
	for i := 0; i < ratelimit.DefaultPolicies[ratelimit.ScopeMFAStepUp].Limit; i++ {
		if _, err := f.limiter.Allow(context.Background(), ratelimit.ScopeMFAStepUp, "t1:u1"); err != nil {
			t.Fatal(err)
		}
	}
}
