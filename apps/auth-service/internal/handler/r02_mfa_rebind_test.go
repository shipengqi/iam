package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/pquerna/otp/totp"
)

type r02Fixture struct {
	router    *handler.Router
	sessions  *sso.MemoryStore
	manager   *mfa.Manager
	store     *mfa.MemoryStore
	orgPolicy *orgmfapolicy.MemoryReader
	users     *memStore
}

func newR02Fixture(t *testing.T) *r02Fixture {
	t.Helper()
	users := newMemStore()
	addUser(users, "13800000002", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	adm := tenantadmission.NewStubAdmission()
	orgPolicies := orgmfapolicy.NewMemoryReader()
	uc := usecase.New(usecase.Deps{
		Reader: users, Writer: users, Captchas: captcha.NewGate(caps), Lockout: lock,
		Admission: adm, Challenges: mfachallenge.NewMemoryStore(),
		Factors: testsupport.PasswordTOTPFactors{}, OrgPolicies: orgPolicies,
	})
	sessions := sso.NewMemoryStore()
	issuer, err := sessionissue.New(adm, sessions)
	if err != nil {
		t.Fatal(err)
	}
	store := mfa.NewMemoryStore()
	manager := mfa.NewManager("IAM", store)
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop(), testsupport.AuthRouterOptions{
		MFA:        manager,
		Subject:    handler.NewSubjectResolver(sessions, nil),
		Challenges: mfachallenge.NewMemoryStore(),
		SessionIss: issuer,
	})
	return &r02Fixture{router: router, sessions: sessions, manager: manager, store: store,
		orgPolicy: orgPolicies, users: users}
}

func (f *r02Fixture) createSession(t *testing.T, authTime time.Time, version int64, methods ...string) *sso.Session {
	t.Helper()
	ctx := authn.NewContext("t_1", "u1", version, authTime.UTC(), methods[0])
	for _, m := range methods[1:] {
		ctx = ctx.Verified(m, authTime.UTC(), false)
	}
	sess, err := f.sessions.Create(domain.WithCredentialVersion(authn.WithContext(context.Background(), ctx), version),
		"t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// bindInitialTOTP 在全新会话上完成首次绑定（无 active 因子，不需要 current_code），
// 返回轮换后的会话、当前 active TOTP 密钥与恢复码。
func (f *r02Fixture) bindInitialTOTP(t *testing.T) (string, string, []string) {
	t.Helper()
	sess := f.createSession(t, time.Now(), 1, authn.MethodPassword)
	enroll := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/enroll", `{}`, "t_1", sess.ID)
	if enroll.Code != http.StatusOK {
		t.Fatalf("first enroll status=%d body=%s", enroll.Code, enroll.Body.String())
	}
	var env struct {
		Data mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(enroll.Body.Bytes(), &env)
	confirm := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/confirm",
		`{"code":"`+codeAt(t, env.Data.Secret, time.Now())+`"}`, "t_1", sess.ID)
	if confirm.Code != http.StatusOK {
		t.Fatalf("first confirm status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	return iamSSOCookie(t, confirm).Value, env.Data.Secret, env.Data.RecoveryCodes
}

// startRebind 用当前会话发起重绑，返回新的 pending 认证器密钥；旧 active 不应被撤销。
func (f *r02Fixture) startRebind(t *testing.T, cookie string) string {
	t.Helper()
	reenroll := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/enroll", `{}`, "t_1", cookie)
	if reenroll.Code != http.StatusOK {
		t.Fatalf("re-enroll status=%d body=%s", reenroll.Code, reenroll.Body.String())
	}
	var env struct {
		Data mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(reenroll.Body.Bytes(), &env)
	if env.Data.Secret == "" {
		t.Fatalf("re-enroll missing secret: %s", reenroll.Body.String())
	}
	return env.Data.Secret
}

// TestR02SessionEnrollmentRequiresRecentAuth 守护：普通 SSO 会话不能仅凭
// 长期登录态发起或确认 TOTP 绑定；旧会话必须重新认证。
func TestR02SessionEnrollmentRequiresRecentAuth(t *testing.T) {
	f := newR02Fixture(t)
	stale := f.createSession(t, time.Now().Add(-20*time.Minute), 1, authn.MethodPassword)

	enroll := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/enroll", `{}`, "t_1", stale.ID)
	if enroll.Code != http.StatusUnauthorized {
		t.Fatalf("stale session enroll status=%d body=%s", enroll.Code, enroll.Body.String())
	}
	if !containsString(enroll.Body.String(), "reauthentication_required") {
		t.Fatalf("stale enroll missing reauthentication_required: %s", enroll.Body.String())
	}

	// 已有 pending 认证器时，旧会话确认也必须被拒绝，且不递增代际。
	pending, err := f.manager.Enroll(context.Background(), "t_1", "u1", "u1")
	if err != nil {
		t.Fatal(err)
	}
	confirm := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/confirm",
		`{"code":"`+codeAt(t, pending.Secret, time.Now())+`"}`, "t_1", stale.ID)
	if confirm.Code != http.StatusUnauthorized {
		t.Fatalf("stale session confirm status=%d body=%s", confirm.Code, confirm.Body.String())
	}
	if got := f.store.CredentialVersion("t_1", "u1"); got != 1 {
		t.Fatalf("stale confirm changed credential version to %d", got)
	}
}

// TestR02SessionRebindRequiresCurrentFactor 覆盖：已有 active TOTP 时，
// 重绑确认必须同时校验当前 active TOTP 与新的 pending 认证器；缺少/错误
// 原因子或策略变化都不能撤销旧认证器，合法重绑后才替换并递增代际。
func TestR02SessionRebindRequiresCurrentFactor(t *testing.T) {
	t.Run("missing current_code keeps old authenticator", func(t *testing.T) {
		f := newR02Fixture(t)
		cookie, oldSecret, _ := f.bindInitialTOTP(t)
		newSecret := f.startRebind(t, cookie)
		next := time.Now().Add(30 * time.Second)
		resp := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/confirm",
			`{"code":"`+codeAt(t, newSecret, next)+`"}`, "t_1", cookie)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("missing current_code status=%d body=%s", resp.Code, resp.Body.String())
		}
		if err := f.manager.VerifyTOTPOnly(context.Background(), "t_1", "u1",
			codeAt(t, oldSecret, next)); err != nil {
			t.Fatalf("old authenticator must remain valid: %v", err)
		}
		if got := f.store.CredentialVersion("t_1", "u1"); got != 2 {
			t.Fatalf("credential_version = %d, want 2", got)
		}
	})

	t.Run("wrong current_code keeps old authenticator", func(t *testing.T) {
		f := newR02Fixture(t)
		cookie, oldSecret, _ := f.bindInitialTOTP(t)
		newSecret := f.startRebind(t, cookie)
		next := time.Now().Add(30 * time.Second)
		resp := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/confirm",
			`{"code":"`+codeAt(t, newSecret, next)+`","current_code":"12345"}`, "t_1", cookie)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("wrong current_code status=%d body=%s", resp.Code, resp.Body.String())
		}
		if err := f.manager.VerifyTOTPOnly(context.Background(), "t_1", "u1",
			codeAt(t, oldSecret, next)); err != nil {
			t.Fatalf("old authenticator must remain valid after wrong current_code: %v", err)
		}
	})

	t.Run("policy change rejects before consuming current factor", func(t *testing.T) {
		f := newR02Fixture(t)
		cookie, oldSecret, _ := f.bindInitialTOTP(t)
		newSecret := f.startRebind(t, cookie)
		f.orgPolicy.Set("t_1", "u1", orgmfapolicy.Policy{
			RequireMFA: false, AllowedFactors: []string{domain.OrgMFAFactorWebAuthn},
		})
		next := time.Now().Add(30 * time.Second)
		resp := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/confirm",
			`{"code":"`+codeAt(t, newSecret, next)+`","current_code":"`+codeAt(t, oldSecret, next)+`"}`,
			"t_1", cookie)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("disallowed TOTP confirm status=%d body=%s", resp.Code, resp.Body.String())
		}
		f.orgPolicy.Set("t_1", "u1", orgmfapolicy.Default())
		// 策略拒绝发生在消费动态码之前：同一时间步的旧码仍可用于旧认证器。
		if err := f.manager.VerifyTOTPOnly(context.Background(), "t_1", "u1",
			codeAt(t, oldSecret, next)); err != nil {
			t.Fatalf("policy rejection must not consume old factor: %v", err)
		}
	})

	t.Run("wrong new code keeps old authenticator", func(t *testing.T) {
		f := newR02Fixture(t)
		cookie, oldSecret, _ := f.bindInitialTOTP(t)
		f.startRebind(t, cookie)
		next := time.Now().Add(30 * time.Second)
		resp := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/confirm",
			`{"code":"12345","current_code":"`+codeAt(t, oldSecret, next)+`"}`, "t_1", cookie)
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("wrong new code status=%d body=%s", resp.Code, resp.Body.String())
		}
		st, err := f.manager.Status(context.Background(), "t_1", "u1")
		if err != nil || !st.Enabled || !st.Pending {
			t.Fatalf("old active + pending must both survive failed new code: %+v err=%v", st, err)
		}
		if got := f.store.CredentialVersion("t_1", "u1"); got != 2 {
			t.Fatalf("credential_version = %d, want 2", got)
		}
	})

	t.Run("legal rebind replaces old authenticator and bumps generation", func(t *testing.T) {
		f := newR02Fixture(t)
		cookie, oldSecret, _ := f.bindInitialTOTP(t)
		other := f.createSession(t, time.Now(), 2, authn.MethodPassword)
		newSecret := f.startRebind(t, cookie)
		next := time.Now().Add(30 * time.Second)
		resp := doJSONCookie(t, f.router, http.MethodPost, "/api/v1/auth/mfa/confirm",
			`{"code":"`+codeAt(t, newSecret, next)+`","current_code":"`+codeAt(t, oldSecret, next)+`"}`,
			"t_1", cookie)
		if resp.Code != http.StatusOK {
			t.Fatalf("legal rebind status=%d body=%s", resp.Code, resp.Body.String())
		}
		rebound := iamSSOCookie(t, resp)
		if rebound.Value == cookie {
			t.Fatal("legal rebind must rotate session credential")
		}
		if got := f.store.CredentialVersion("t_1", "u1"); got != 3 {
			t.Fatalf("credential_version = %d, want 3", got)
		}
		st, err := f.manager.Status(context.Background(), "t_1", "u1")
		if err != nil || !st.Enabled || st.Pending {
			t.Fatalf("status after rebind = %+v err=%v", st, err)
		}
		// 旧 TOTP 已撤销：旧密钥动态码不再通过。
		if err := f.manager.VerifyTOTPOnly(context.Background(), "t_1", "u1",
			codeAt(t, oldSecret, time.Now().Add(60*time.Second))); !errors.Is(err, mfa.ErrInvalidCode) {
			t.Fatalf("old TOTP after rebind = %v, want ErrInvalidCode", err)
		}
		// R14：原会话显式回收，新会话可用。
		if _, err := f.sessions.Get(context.Background(), "t_1", cookie); !errors.Is(err, sso.ErrNoSession) {
			t.Fatalf("previous session must be retired after confirm, got %v", err)
		}
		if _, err := f.sessions.Get(context.Background(), "t_1", other.ID); err != nil {
			// 该 fixture 的权威用户代际未随内存因子存储递增，其它设备会话由代际门禁拒绝而非清理。
			t.Fatalf("other device session must remain readable in this fixture: %v", err)
		}
		if _, err := f.sessions.Get(context.Background(), "t_1", rebound.Value); err != nil {
			t.Fatalf("rebound session must be usable: %v", err)
		}
	})
}

func containsString(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
