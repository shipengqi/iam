package usecase_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func newCaptchaStore() captcha.Store { return captcha.NewMemoryStore() }
func newLockService() *lockout.Service {
	return lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
}

// ucFor 用 StubAdmission 注入已准入配置：租户策略只经唯一准入 seam 进入用例，
// 不存在第二个配置读取 port。
func ucFor(store *memUserStore, cfg domain.TenantConfig) *usecase.AuthUsecase {
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	return testsupport.AuthUsecase(store, store, newCaptchaStore(), newLockService(), adm)
}

func TestRegisterUsesTenantPasswordPolicy(t *testing.T) {
	store := newMemUserStore()
	cfg := domain.DefaultTenantConfig()
	// 租户放宽策略：6 位、不要符号、不要大写
	cfg.Password.MinLength = 6
	cfg.Password.RequireSymbol = false
	cfg.Password.RequireUpper = false

	uc := ucFor(store, cfg)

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
	cfg := domain.DefaultTenantConfig()
	cfg.Password.MinLength = 12
	cfg.Password.RequireSymbol = true

	uc := ucFor(store, cfg)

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
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.AllowRegister = false

	uc := ucFor(store, cfg)

	_, err := uc.Register(authCtx(), usecase.RegisterInput{Phone: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeForbidden {
		t.Fatalf("expected FORBIDDEN, got %v", err)
	}
}

func TestLoginUsesTenantCaptchaPolicy(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	cfg := domain.DefaultTenantConfig()
	cfg.Login.CaptchaAfter = 1 // 租户要求 1 次失败后就要验证码

	uc := ucFor(store, cfg)
	ctx := authCtx()

	uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeValidation {
		t.Fatalf("tenant captcha policy not applied: %v", err)
	}
}
