package handler_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/accountrecovery"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"golang.org/x/crypto/bcrypt"
)

// resetDeps 汇总找回密码最小测试桩。
type resetDeps struct {
	users    *memStore
	cfg      *staticConfig
	mailer   *mail.NoopMailer
	revoker  *noopRevoker
	sessions *sso.MemoryStore
}

type staticConfig struct{ cfg domain.TenantConfig }

func (c *staticConfig) GetConfig(context.Context, string) (domain.TenantConfig, error) {
	return c.cfg, nil
}

type noopRevoker struct{}

func (*noopRevoker) RevokeUser(context.Context, string, string, time.Duration) error { return nil }

func newResetRouter(t *testing.T) (http.Handler, *resetDeps) {
	t.Helper()
	users := newMemStore()
	hash, _ := bcrypt.GenerateFromPassword([]byte("Old!Pass123"), 12)
	now := time.Now()
	users.add(&domain.User{ID: "u1", Email: "alice@example.com", Username: "alice", PasswordHash: string(hash), Status: "active", EmailVerifiedAt: &now})
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy())
	uc := usecase.NewAuthUsecase(users, users, caps, lock, tenantadmission.NewStubAdmission())
	router := handler.NewRouter(uc, captcha.NewGenerator(), caps, ratelimit.NewNoop())

	deps := &resetDeps{
		users: users, cfg: &staticConfig{cfg: domain.DefaultTenantConfig()},
		mailer: &mail.NoopMailer{}, revoker: &noopRevoker{}, sessions: sso.NewMemoryStore(),
	}
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 0))
	revocation := platformcred.New(platformcred.NewMemorySink(), platformcred.NewMemoryReporter(), time.Hour)
	svc := accountrecovery.NewService(users, users, accountrecovery.NewMemoryStore(), deps.mailer, adm, revocation, "http://localhost:5173")
	router.SetRecovery(svc)
	return router, deps
}

func TestForgotPasswordEndpointAlwaysOK(t *testing.T) {
	router, deps := newResetRouter(t)
	w := doJSON(t, router, "POST", "/api/v1/auth/forgot-password", `{"identifier":"alice@example.com"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if deps.mailer.Count() != 1 {
		t.Fatalf("expected 1 email, got %d", deps.mailer.Count())
	}
	// 不存在的账号同样 200，且不发信。
	w = doJSON(t, router, "POST", "/api/v1/auth/forgot-password", `{"identifier":"nobody@example.com"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("unknown account status=%d", w.Code)
	}
	if deps.mailer.Count() != 1 {
		t.Fatalf("unknown account should not send email, got %d", deps.mailer.Count())
	}
}

func TestForgotPasswordRequiresTenant(t *testing.T) {
	router, _ := newResetRouter(t)
	w := doJSON(t, router, "POST", "/api/v1/auth/forgot-password", `{"identifier":"alice@example.com"}`, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d", w.Code)
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Success || env.Error.Code != response.CodeTenantMissing {
		t.Fatalf("expected tenant missing error, body=%s", w.Body.String())
	}
}

func TestResetPasswordEndpointSuccess(t *testing.T) {
	router, deps := newResetRouter(t)
	// 触发发信以取得 token。
	w := doJSON(t, router, "POST", "/api/v1/auth/forgot-password", `{"identifier":"alice@example.com"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	body := deps.mailer.Messages[0].Body
	idx := strings.Index(body, "token=")
	token := body[idx+len("token="):]
	if end := strings.IndexAny(token, "\"&< "); end >= 0 {
		token = token[:end]
	}
	w = doJSON(t, router, "POST", "/api/v1/auth/reset-password", `{"token":"`+token+`","password":"New!Pass456"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("reset status=%d body=%s", w.Code, w.Body.String())
	}
	u, _ := deps.users.GetByID(context.Background(), "u1")
	if bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte("New!Pass456")) != nil {
		t.Fatal("password not changed")
	}
}

func TestVerifyMfaEndpoint(t *testing.T) {
	// 该端点签名在 handler 内部依赖私有接口，这里通过 httptest 直连验证未注入时的行为。
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy())
	users := newMemStore()
	uc := usecase.NewAuthUsecase(users, users, caps, lock, tenantadmission.NewStubAdmission())
	router := handler.NewRouter(uc, captcha.NewGenerator(), caps, ratelimit.NewNoop())

	w := doJSON(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"123456"}`, "t_1")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d", w.Code)
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Success || !strings.Contains(env.Error.Message, "not connected") {
		t.Fatalf("expected not-connected error, body=%s", w.Body.String())
	}
}

func TestRandomTokenUniqueness(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		buf := make([]byte, 32)
		_, _ = rand.Read(buf)
		token := accountrecovery.HashToken(string(buf))
		if seen[token] {
			t.Fatal("duplicate token hash")
		}
		seen[token] = true
	}
}
