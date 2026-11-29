package usecase_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func newCaptchaStore() captcha.Store { return captcha.NewMemoryStore() }
func newLockService() *lockout.Service {
	return lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy())
}

// setConfig 用 StubAdmission 注入已准入配置，走唯一准入 seam。
func setConfig(t *testing.T, uc *usecase.AuthUsecase, cfg domain.TenantConfig) {
	t.Helper()
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 0))
	uc.SetAdmission(adm)
}

type memConfigReader struct {
	cfg domain.TenantConfig
}

func (r *memConfigReader) GetConfig(ctx context.Context, tenantID string) (domain.TenantConfig, error) {
	return r.cfg, nil
}

func TestRegisterUsesTenantPasswordPolicy(t *testing.T) {
	store := newMemUserStore()
	reader := &memConfigReader{cfg: domain.DefaultTenantConfig()}
	// 租户放宽策略：6 位、不要符号、不要大写
	reader.cfg.Password.MinLength = 6
	reader.cfg.Password.RequireSymbol = false
	reader.cfg.Password.RequireUpper = false

	uc := usecase.NewAuthUsecase(store, store, newCaptchaStore(), newLockService())
	setConfig(t, uc, reader.cfg)

	u, err := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "lowercase1"})
	if err != nil {
		t.Fatalf("weak-by-default password should pass relaxed policy: %v", err)
	}
	if u == nil {
		t.Fatal("user not created")
	}
}

func TestRegisterUsesStrictTenantPasswordPolicy(t *testing.T) {
	store := newMemUserStore()
	reader := &memConfigReader{cfg: domain.DefaultTenantConfig()}
	reader.cfg.Password.MinLength = 12
	reader.cfg.Password.RequireSymbol = true

	uc := usecase.NewAuthUsecase(store, store, newCaptchaStore(), newLockService())
	setConfig(t, uc, reader.cfg)

	_, err := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	if err == nil {
		t.Fatal("11 chars should fail min_length 12")
	}
	_, err = uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000002", Password: "VeryStr0ng!Pass"})
	if err != nil {
		t.Fatalf("strong password should pass: %v", err)
	}
}

func TestRegisterDisabledByTenant(t *testing.T) {
	store := newMemUserStore()
	reader := &memConfigReader{cfg: domain.DefaultTenantConfig()}
	reader.cfg.Auth.AllowRegister = false

	uc := usecase.NewAuthUsecase(store, store, newCaptchaStore(), newLockService())
	setConfig(t, uc, reader.cfg)

	_, err := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden {
		t.Fatalf("expected FORBIDDEN, got %v", err)
	}
}

func TestLoginUsesTenantCaptchaPolicy(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	reader := &memConfigReader{cfg: domain.DefaultTenantConfig()}
	reader.cfg.Login.CaptchaAfter = 1 // 租户要求 1 次失败后就要验证码

	uc := usecase.NewAuthUsecase(store, store, newCaptchaStore(), newLockService())
	setConfig(t, uc, reader.cfg)
	ctx := authCtx()

	uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Message != "captcha required" {
		t.Fatalf("tenant captcha policy not applied: %v", err)
	}
}
