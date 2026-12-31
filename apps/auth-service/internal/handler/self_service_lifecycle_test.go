package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/accountrecovery"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

type lifecycleMemStore struct {
	*memStore
	rehashed int
}

func (s *lifecycleMemStore) UpdatePasswordHash(_ context.Context, _, userID, hash string) error {
	s.byID[userID].PasswordHash = hash
	s.byID[userID].CredentialVersion++
	return nil
}

func (s *lifecycleMemStore) UpdatePasswordWithHistory(_ context.Context, _, userID, _, newHash string, _ int) error {
	s.byID[userID].PasswordHash = newHash
	s.byID[userID].CredentialVersion++
	return nil
}

func (s *lifecycleMemStore) UpdateEmailVerified(_ context.Context, _, userID, email string) error {
	now := time.Now().UTC()
	s.byID[userID].Email = email
	s.byID[userID].EmailVerifiedAt = &now
	return nil
}

func (s *lifecycleMemStore) UpgradePasswordHash(_ context.Context, _, userID, previousHash, newHash string) error {
	u := s.byID[userID]
	if u != nil && u.PasswordHash == previousHash {
		u.PasswordHash = newHash
		s.rehashed++
	}
	return nil
}

func TestSelfServicePasswordChangeAndResetLockoutClear(t *testing.T) {
	base := newMemStore()
	addUser(base, "13800000001", "Str0ng!Pass1")
	now := time.Now().UTC()
	base.byID["u1"].Email = "alice@example.com"
	base.byID["u1"].EmailVerifiedAt = &now
	base.byEmail["alice@example.com"] = base.byID["u1"]
	users := &lifecycleMemStore{memStore: base}

	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	adm := tenantadmission.NewStubAdmission()
	uc := testsupport.AuthUsecase(users, users, caps, lock, adm)
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	memTokens := accountrecovery.NewMemoryStore()
	recovery := accountrecovery.NewService(accountrecovery.Deps{
		Users:      users,
		Writer:     users,
		Store:      memTokens,
		Throttle:   ratelimit.NewNoop(),
		Captchas:   captcha.NewGate(caps),
		Mailer:     &mail.NoopMailer{},
		Admission:  adm,
		Completion: accountrecovery.NewMemoryCompletion(users, users),
		Sessions:   sessions,
		Lockouts:   lock,
		PagesURL:   "https://pages.example.com",
		Auditor:    notify.NewAuditor(&notify.NoopQueue{}),
		Renderer:   mail.NewTemplateRenderer(),
		Brands:     tenantbranding.StaticReader{Config: tenantbranding.Default("t_1")},
		MinWait:    time.Millisecond,
	})
	mfaMgr := mfa.NewManager("IAM", mfa.NewMemoryStore())
	ss := selfservice.New(selfservice.Deps{
		Admission:       adm,
		Policy:          uc,
		Completion:      uc.Completion(),
		Users:           users,
		PasswordHistory: passwordhistory.New(passwordhistory.NewMemoryStore()),
		MFA:             mfaMgr,
		Transactions:    selfservice.NewMemoryTransactions(notify.NewAuditor(&notify.NoopQueue{}), nil),
		Sessions:        sessions,
		SessionIss:      issuer,
		Limiter:         ratelimit.NewNoop(),
		Lockouts:        lock,
		Brands:          tenantbranding.StaticReader{Config: tenantbranding.Default("t_1")},
		Renderer:        mail.NewTemplateRenderer(),
	})
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		Recovery:    recovery,
		Challenges:  mfachallenge.NewMemoryStore(),
		SessionIss:  issuer,
		MFA:         mfaMgr,
		Subject:     handler.NewSubjectResolver(sessions, nil),
		SelfService: ss,
	})

	sess, err := sessions.Create(domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 错误旧密码必须被 401 拒绝。
	bad := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/password/change",
		`{"current_password":"Wrong!Pass1","new_password":"N3w!Str0ngPass2"}`, "t_1", sess.ID)
	if bad.Code != http.StatusUnauthorized {
		t.Fatalf("wrong current password: status = %d, body = %s", bad.Code, bad.Body.String())
	}

	// 正确旧密码改密成功，并重签当前会话 Cookie。
	ok := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/password/change",
		`{"current_password":"Str0ng!Pass1","new_password":"N3w!Str0ngPass2"}`, "t_1", sess.ID)
	if ok.Code != http.StatusOK {
		t.Fatalf("change password: status = %d, body = %s", ok.Code, ok.Body.String())
	}
	if users.byID["u1"].CredentialVersion != 2 {
		t.Fatalf("credential_version = %d, want 2", users.byID["u1"].CredentialVersion)
	}
	if !passwordhash.Default().Verify(users.byID["u1"].PasswordHash, "N3w!Str0ngPass2") {
		t.Fatal("password hash was not updated to new password")
	}
	var reissuedCookie *http.Cookie
	for _, ck := range ok.Result().Cookies() {
		if ck.Name == "iam_sso" && ck.Value != "" {
			reissuedCookie = ck
		}
	}
	if reissuedCookie == nil {
		t.Fatalf("expected reissued iam_sso cookie after password change")
	}

	// 验证密码重置同样清除账号锁定：先锁死账号再执行 Reset，随后锁状态归零。
	acctKey := lockout.UserKey("t_1", "u1")
	policy := lockout.DefaultPolicy()
	for i := 0; i < policy.MaxFailures+1; i++ {
		_, _, _ = lock.RecordFailure(context.Background(), acctKey, policy)
	}
	if st, err := lock.Check(context.Background(), acctKey); err != nil || !st.Locked {
		t.Fatalf("account should be locked before reset: status=%+v err=%v", st, err)
	}
	rawToken := "reset-token-clear-lockout"
	if err := memTokens.Issue(context.Background(), "t_1", accountrecovery.PurposePasswordReset,
		accountrecovery.HashToken(rawToken), "u1", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := recovery.Reset(domain.WithTenant(context.Background(), "t_1"), rawToken, "R3set!Str0ngPass3"); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if st, err := lock.Check(context.Background(), acctKey); err != nil || st.Locked {
		t.Fatalf("lockout must be cleared after password reset: status=%+v err=%v", st, err)
	}
}

func TestLoginTransparentlyUpgradesLegacyPasswordHash(t *testing.T) {
	users := &lifecycleMemStore{memStore: newMemStore()}
	legacyBytes, err := bcrypt.GenerateFromPassword([]byte("Str0ng!Pass1"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	u := &domain.User{
		ID: "u_legacy", TenantID: "t_1", Username: "legacy", Phone: "13800000099",
		PasswordHash: string(legacyBytes), Status: domain.AccountActive, CredentialVersion: 3,
	}
	users.byID[u.ID] = u
	users.byPhone[u.Phone] = u

	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	adm := tenantadmission.NewStubAdmission()
	uc := testsupport.AuthUsecase(users, users, caps, lock, adm)

	res, err := uc.Login(domain.WithTenant(context.Background(), "t_1"), usecase.LoginInput{
		Identifier: "13800000099",
		Password:   "Str0ng!Pass1",
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if users.rehashed != 1 {
		t.Fatalf("rehashed = %d, want 1", users.rehashed)
	}
	if res.NeedsRehash {
		t.Fatalf("NeedsRehash = true after transparent upgrade, want false")
	}
	if !passwordhash.Default().IsCurrent(users.byID[u.ID].PasswordHash) {
		t.Fatalf("upgraded hash is not current format: %q", users.byID[u.ID].PasswordHash)
	}
	if users.byID[u.ID].CredentialVersion != 3 {
		t.Fatalf("transparent rehash must not bump credential_version, got %d", users.byID[u.ID].CredentialVersion)
	}
}

func TestSelfServiceMfaStatusRegenerateAndDisable(t *testing.T) {
	base := newMemStore()
	addUser(base, "13800000001", "Str0ng!Pass1")
	users := &lifecycleMemStore{memStore: base}
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	adm := tenantadmission.NewStubAdmission()
	uc := testsupport.AuthUsecase(users, users, caps, lock, adm)
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	manager := mfa.NewManager("IAM", mfa.NewMemoryStore())
	ss := selfservice.New(selfservice.Deps{
		Admission:       adm,
		Policy:          uc,
		Completion:      uc.Completion(),
		Users:           users,
		PasswordHistory: passwordhistory.New(passwordhistory.NewMemoryStore()),
		MFA:             manager,
		Transactions:    selfservice.NewMemoryTransactions(notify.NewAuditor(&notify.NoopQueue{}), nil),
		Sessions:        sessions,
		SessionIss:      issuer,
		Limiter:         ratelimit.NewNoop(),
	})
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		Challenges:  mfachallenge.NewMemoryStore(),
		SessionIss:  issuer,
		MFA:         manager,
		Subject:     handler.NewSubjectResolver(sessions, nil),
		SelfService: ss,
	})

	sess, err := sessions.Create(domain.WithCredentialVersion(
		authn.WithContext(context.Background(),
			authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodPassword)), 1), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 1. 绑定并确认 TOTP。
	enrResp := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/enroll", `{}`, "t_1", sess.ID)
	if enrResp.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", enrResp.Code, enrResp.Body.String())
	}
	var enrEnv struct {
		Data mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(enrResp.Body.Bytes(), &enrEnv)
	totpCode, err := totp.GenerateCode(enrEnv.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	confResp := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/confirm",
		`{"code":"`+totpCode+`"}`, "t_1", sess.ID)
	if confResp.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", confResp.Code, confResp.Body.String())
	}
	activeCookie := sess.ID
	for _, ck := range confResp.Result().Cookies() {
		if ck.Name == "iam_sso" && ck.Value != "" {
			activeCookie = ck.Value
		}
	}

	// 2. 查询状态：totp_enabled=true, recovery_codes_remaining=10。
	stResp := doJSONCookie(t, router, http.MethodGet, "/api/v1/auth/mfa/status", "", "t_1", activeCookie)
	if stResp.Code != http.StatusOK {
		t.Fatalf("status: %d %s", stResp.Code, stResp.Body.String())
	}
	var stEnv struct {
		Data struct {
			TOTPEnabled            bool `json:"totp_enabled"`
			RecoveryCodesRemaining int  `json:"recovery_codes_remaining"`
		} `json:"data"`
	}
	_ = json.Unmarshal(stResp.Body.Bytes(), &stEnv)
	if !stEnv.Data.TOTPEnabled || stEnv.Data.RecoveryCodesRemaining != 10 {
		t.Fatalf("unexpected status: %+v", stEnv.Data)
	}

	// 3. 重生成恢复码。
	nextCode, err := totp.GenerateCode(enrEnv.Data.Secret, time.Now().Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	regenResp := doJSONCookie(t, router, http.MethodPost, "/api/v1/auth/mfa/recovery-codes/regenerate",
		`{"code":"`+nextCode+`"}`, "t_1", activeCookie)
	if regenResp.Code != http.StatusOK {
		t.Fatalf("regenerate: %d %s", regenResp.Code, regenResp.Body.String())
	}
	var regenEnv struct {
		Data struct {
			RecoveryCodes []string `json:"recovery_codes"`
		} `json:"data"`
	}
	_ = json.Unmarshal(regenResp.Body.Bytes(), &regenEnv)
	if len(regenEnv.Data.RecoveryCodes) != 10 || regenEnv.Data.RecoveryCodes[0] == enrEnv.Data.RecoveryCodes[0] {
		t.Fatalf("expected 10 fresh recovery codes, got %+v", regenEnv.Data.RecoveryCodes)
	}

	// 4. 自助关闭 TOTP（当策略强制 MFA 时拒绝 409 且不消费动态码；可选时成功关闭）。
	store2 := mfa.NewMemoryStore()
	mgr2 := mfa.NewManager("IAM", store2)
	enr2, err := mgr2.Enroll(context.Background(), "t_1", "u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	c0, _ := totp.GenerateCode(enr2.Secret, time.Now().Add(-30*time.Second))
	if err := mgr2.Confirm(context.Background(), "t_1", "u1", c0); err != nil {
		t.Fatal(err)
	}
	reqCfg := domain.DefaultTenantConfig()
	reqCfg.Auth.RequireMFA = true
	admReq := tenantadmission.NewStubAdmission()
	admReq.SetAdmitted(tenantadmission.NewAdmission(reqCfg, "t_1", 1))
	ucReq := testsupport.AuthUsecase(users, users, caps, lock, admReq)
	issuerReq, _ := sessionissue.New(admReq, sessions)
	ssReq := selfservice.New(selfservice.Deps{
		Admission:       admReq,
		Policy:          ucReq,
		Completion:      ucReq.Completion(),
		Users:           users,
		PasswordHistory: passwordhistory.New(passwordhistory.NewMemoryStore()),
		MFA:             mgr2,
		Transactions:    selfservice.NewMemoryTransactions(notify.NewAuditor(&notify.NoopQueue{}), nil),
		Sessions:        sessions,
		SessionIss:      issuerReq,
		Limiter:         ratelimit.NewNoop(),
	})
	routerReq := testsupport.AuthRouter(ucReq, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		Challenges:  mfachallenge.NewMemoryStore(),
		SessionIss:  issuerReq,
		MFA:         mgr2,
		Subject:     handler.NewSubjectResolver(sessions, nil),
		SelfService: ssReq,
	})
	c1, _ := totp.GenerateCode(enr2.Secret, time.Now())
	blocked := doJSONCookie(t, routerReq, http.MethodPost, "/api/v1/auth/mfa/disable",
		`{"code":"`+c1+`"}`, "t_1", activeCookie)
	if blocked.Code != http.StatusConflict {
		t.Fatalf("disable under mandatory MFA: status = %d, body = %s, want 409", blocked.Code, blocked.Body.String())
	}

	ssOpt := selfservice.New(selfservice.Deps{
		Admission:       adm,
		Policy:          uc,
		Completion:      uc.Completion(),
		Users:           users,
		PasswordHistory: passwordhistory.New(passwordhistory.NewMemoryStore()),
		MFA:             mgr2,
		Transactions:    selfservice.NewMemoryTransactions(notify.NewAuditor(&notify.NoopQueue{}), nil),
		Sessions:        sessions,
		SessionIss:      issuer,
		Limiter:         ratelimit.NewNoop(),
	})
	routerOpt := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		Challenges:  mfachallenge.NewMemoryStore(),
		SessionIss:  issuer,
		MFA:         mgr2,
		Subject:     handler.NewSubjectResolver(sessions, nil),
		SelfService: ssOpt,
	})
	// 被 409 拒绝时未消费 c1，因此同一时间步的 c1 在可选策略下仍可直接生效！
	disabled := doJSONCookie(t, routerOpt, http.MethodPost, "/api/v1/auth/mfa/disable",
		`{"code":"`+c1+`"}`, "t_1", activeCookie)
	if disabled.Code != http.StatusOK {
		t.Fatalf("disable under optional MFA: status = %d, body = %s", disabled.Code, disabled.Body.String())
	}
	stAfter, err := mgr2.Status(context.Background(), "t_1", "u1")
	if err != nil || stAfter.Enabled {
		t.Fatalf("expected totp disabled, got (%+v, %v)", stAfter, err)
	}
}
