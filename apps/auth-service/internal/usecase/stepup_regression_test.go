package usecase_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/loginrisk"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 只在凭据后（UserID 非空）命中风险：模拟 new_ip_and_device。
// 预凭据阶段一律无挑战，确保第一次登录能走到 step-up。
type postCredentialRisk struct{ failRecord bool }

func (r postCredentialRisk) Assess(_ context.Context, s loginrisk.Signal) loginrisk.Verdict {
	if s.UserID != "" {
		return loginrisk.Verdict{Challenge: true, Reasons: []string{"new_ip_and_device"}}
	}
	return loginrisk.Verdict{}
}

func (r postCredentialRisk) RecordFailure(context.Context, string, string, string) error {
	if r.failRecord {
		return errors.New("redis down")
	}
	return nil
}
func (r postCredentialRisk) RecordSuccess(context.Context, string, string, string, string) error {
	if r.failRecord {
		return errors.New("redis down")
	}
	return nil
}

// 构造一个可注入 Risk 的 usecase，其余依赖沿用测试基线 adapter。
func newRiskUsecase(store *memUserStore, caps captcha.Store, adm *tenantadmission.StubAdmission,
	risk loginrisk.Assessor) *usecase.AuthUsecase {
	return usecase.New(usecase.Deps{
		Reader: store, Writer: store, Captchas: captcha.NewGate(caps),
		Lockout: lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention),
		Risk:    risk, Admission: adm,
		Challenges: mfachallenge.NewMemoryStore(), Factors: testsupport.PasswordTOTPFactors{},
		OrgPolicies: testsupport.BaselineOrgPolicy{},
	})
}

func stepUpAdmission() *tenantadmission.StubAdmission {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = true
	cfg.Auth.CaptchaBehaviorEnabled = false
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
	return adm
}

// step-up 命中后必须消费用户重提的答案，否则重提时预凭据判定已不成立、
// step-up 又命中同一风险，永远返回 CAPTCHA_REQUIRED（原实现死循环）。
func TestLoginStepUpConsumesResubmittedCaptcha(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	caps := captcha.NewMemoryStore()
	adm := stepUpAdmission()
	uc := newRiskUsecase(store, caps, adm, postCredentialRisk{})
	ctx := authCtx()

	// 第一次：密码正确但 step-up 命中 → CAPTCHA_REQUIRED(behavior)。
	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "Str0ng!Pass"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeCaptchaRequired {
		t.Fatalf("step-up must require captcha, got %v", err)
	}

	// 预置一张图像挑战（纯文本答案，排除行为验证码角度语义干扰）。
	const challengeID = "stepup-cap"
	const answerText = "AB12"
	scope := captcha.Scope{TenantID: "t_1", Kind: captcha.KindImage}
	if err := caps.Save(ctx, challengeID, scope, answerText, time.Minute); err != nil {
		t.Fatal(err)
	}

	// 第二次：带答案重提。预凭据不要求 → step-up 命中 → 必须校验并消费该答案 → 登录成功。
	result, err := uc.Login(ctx, usecase.LoginInput{
		Identifier: "13800000001", Password: "Str0ng!Pass",
		CaptchaID: challengeID, CaptchaAns: answerText,
	})
	if err != nil {
		t.Fatalf("resubmitted captcha must complete login, got %v", err)
	}
	if result.User.ID != "u1" {
		t.Fatalf("unexpected user: %+v", result.User)
	}
}

// 风险辅助信号写失败（Redis 抖动）不得改写认证结果：
// 密码错误仍是 invalid credentials，而不是 500。
func TestRiskRecordFailureDoesNotChangeAuthOutcome(t *testing.T) {
	store := newMemUserStore()
	store.add(makeUser("13800000001", "a@x.com", "Str0ng!Pass", "active"))
	caps := captcha.NewMemoryStore()
	// 两种验证码都关：登录不需要挑战，专注验证风险写失败不改变结果。
	noCaptchaCfg := domain.DefaultTenantConfig()
	noCaptchaCfg.Auth.CaptchaImageEnabled = false
	noCaptchaCfg.Auth.CaptchaBehaviorEnabled = false
	noCaptchaAdm := tenantadmission.NewStubAdmission()
	noCaptchaAdm.SetAdmitted(tenantadmission.NewAdmission(noCaptchaCfg, "", 1))
	uc := newRiskUsecase(store, caps, noCaptchaAdm, postCredentialRisk{failRecord: true})
	ctx := authCtx()

	_, err := uc.Login(ctx, usecase.LoginInput{Identifier: "13800000001", Password: "wrong"})
	api, ok := err.(*response.APIError)
	if !ok || api.Code != response.CodeValidation {
		t.Fatalf("risk write failure must not turn bad password into 500, got %v", err)
	}
}

// 账号存在性 oracle：同一邮箱的大小写变体必须共享验证码失败计数，
// 无论账号是否存在。否则真实账号（userID 归并）与不存在标识（identifier 独立）
// 在换拼写时触发验证码的时机不同，攻击者据此判断账号是否存在。
func TestCaptchaFailuresIndependentOfAccountExistence(t *testing.T) {
	for _, tc := range []struct {
		name     string
		withUser bool
	}{
		{"existing account", true},
		{"unknown account", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemUserStore()
			if tc.withUser {
				store.add(makeUser("13800000001", "alice@example.com", "Str0ng!Pass", "active"))
			}
			caps := captcha.NewMemoryStore()
			adm := tenantadmission.NewStubAdmission()
			cfg := domain.DefaultTenantConfig()
			cfg.Auth.CaptchaBehaviorEnabled = true
			adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))
			// 用真实 risk 的 failed_attempts 规则（无需 Redis）：只看 Signal.Failures，
			// 才能验证预凭据验证码信号对账号存在性的一致性。
			uc := newRiskUsecase(store, caps, adm, loginrisk.New(nil))
			ctx := authCtx()

			// 用大小写变体交替失败 3 次：IdentifierKey 已 ToLower，应共享计数。
			variants := []string{"Alice@Example.com", "alice@example.com", "ALICE@EXAMPLE.COM"}
			for _, id := range variants {
				_, _ = uc.Login(ctx, usecase.LoginInput{Identifier: id, Password: "wrong"})
			}
			// 第 4 次用另一种拼写提交正确密码，必须要求验证码（两种账号状态一致）。
			_, err := uc.Login(ctx, usecase.LoginInput{
				Identifier: "aLiCe@ExAmPlE.cOm", Password: "Str0ng!Pass",
			})
			api, ok := err.(*response.APIError)
			if !ok || api.Code != response.CodeCaptchaRequired {
				t.Fatalf("expected CAPTCHA_REQUIRED regardless of account existence, got %v", err)
			}
		})
	}
}
