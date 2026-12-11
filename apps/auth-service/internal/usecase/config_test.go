package usecase_test

import (
	"encoding/json"
	"testing"
	"time"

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
func ucFor(store *memUserStore, cfg domain.TenantConfig) (*usecase.AuthUsecase, captcha.Store) {
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	caps := newCaptchaStore()
	return testsupport.AuthUsecase(store, store, caps, newLockService(), adm), caps
}

// captchaForRegisterBaseline 对应 StubAdmission 的默认配置（两种验证码都关闭，
// 高风险入口按 fail-closed 退回图像挑战）。
func captchaForRegisterBaseline(t *testing.T, caps captcha.Store) captcha.Input {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = false
	cfg.Auth.CaptchaBehaviorEnabled = false
	return captchaForRegister(t, caps, cfg)
}

// captchaForRegister 为「不关注人机校验」的注册用例准备一份通过校验的答案。
// 高风险入口不可关闭，因此这些用例必须显式携带答案。
func captchaForRegister(t *testing.T, caps captcha.Store, cfg domain.TenantConfig) captcha.Input {
	t.Helper()
	// 挑战绑定签发租户：这里必须与用例实际调用的租户上下文一致（authCtx）。
	ctx := authCtx()
	if !cfg.Auth.CaptchaBehaviorEnabled {
		// 高风险入口两种都关时兜底图像；这里绕过 Issue 的启用检查直接放一张。
		id := "test-image-captcha"
		scope := captcha.Scope{TenantID: "t_1", Kind: captcha.KindImage}
		if err := caps.Save(ctx, id, scope, "ABCD", time.Minute); err != nil {
			t.Fatal(err)
		}
		return captcha.Input{ID: id, Text: "ABCD"}
	}
	adm := tenantadmission.NewAdmission(cfg, "", 1)
	ch, err := captcha.NewGate(caps).Issue(ctx, adm, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	scope, answer, err := caps.Take(ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := caps.Save(ctx, ch.ID, scope, answer, time.Minute); err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Points []struct{ X, Y int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(answer), &parsed); err != nil || len(parsed.Points) == 0 {
		t.Fatalf("behavior answer: %s / %v", answer, err)
	}
	points := make([]captcha.Point, 0, len(parsed.Points))
	for _, p := range parsed.Points {
		points = append(points, captcha.Point{X: p.X, Y: p.Y})
	}
	return captcha.Input{ID: ch.ID, Points: points}
}

func TestRegisterUsesTenantPasswordPolicy(t *testing.T) {
	store := newMemUserStore()
	cfg := domain.DefaultTenantConfig()
	// 租户放宽策略：6 位、不要符号、不要大写
	cfg.Password.MinLength = 6
	cfg.Password.RequireSymbol = false
	cfg.Password.RequireUpper = false

	uc, caps := ucFor(store, cfg)

	u, err := uc.Register(authCtx(), usecase.RegisterInput{
		Phone: "13800000001", Password: "lowercase1",
		Captcha: captchaForRegister(t, caps, cfg),
	})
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

	uc, caps := ucFor(store, cfg)

	_, err := uc.Register(authCtx(), usecase.RegisterInput{
		Phone: "13800000001", Password: "Str0ng!Pass", Captcha: captchaForRegister(t, caps, cfg),
	})
	if err == nil {
		t.Fatal("11 chars should fail min_length 12")
	}
	_, err = uc.Register(authCtx(), usecase.RegisterInput{
		Phone: "13800000002", Password: "VeryStr0ng!Pass", Captcha: captchaForRegister(t, caps, cfg),
	})
	if err != nil {
		t.Fatalf("strong password should pass: %v", err)
	}
}

func TestRegisterDisabledByTenant(t *testing.T) {
	store := newMemUserStore()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.AllowRegister = false

	uc, _ := ucFor(store, cfg)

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
	cfg.Login.BehaviorCaptchaAfter = 1 // 租户要求 1 次失败后就要验证码
	cfg.Auth.CaptchaBehaviorEnabled = true

	uc, _ := ucFor(store, cfg)
	ctx := authCtx()

	uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeCaptchaRequired {
		t.Fatalf("tenant captcha policy not applied: %v", err)
	}
}
