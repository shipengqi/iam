package captcha_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func codeOf(err error) string {
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) {
		return ""
	}
	return string(apiErr.Code)
}

// 策略要求 behavior，但提交一张图像挑战：必须 CAPTCHA_INVALID，且挑战被消费，
// 不能用低成本种类满足高要求入口（INV-2）。反向同理。
func TestGateCheckBindsRecordKindToWant(t *testing.T) {
	ctx := context.Background()
	bothCfg := domain.DefaultTenantConfig()
	bothCfg.Auth.CaptchaImageEnabled = true
	bothCfg.Auth.CaptchaBehaviorEnabled = true
	both := tenantadmission.NewAdmission(bothCfg, "", 1)

	for _, tc := range []struct {
		name   string
		scope  captcha.Scope
		want   []captcha.Kind
		answer captcha.Input
	}{
		{
			name:  "image record cannot satisfy behavior requirement",
			scope: imageScope(""), want: []captcha.Kind{captcha.KindBehavior},
			answer: captcha.Input{Text: "AB12"},
		},
		{
			name:  "behavior record cannot satisfy image requirement",
			scope: clickScope(""), want: []captcha.Kind{captcha.KindImage},
			answer: captcha.Input{Text: "AB12"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := captcha.NewMemoryStore()
			if err := store.Save(ctx, "cap", tc.scope, "AB12", time.Minute); err != nil {
				t.Fatal(err)
			}
			gate := captcha.NewGate(store)
			in := tc.answer
			in.ID = "cap"
			if err := gate.Check(ctx, both, tc.want, in); codeOf(err) != string(response.CodeCaptchaInvalid) {
				t.Fatalf("mismatched kind must be CAPTCHA_INVALID, got %v", err)
			}
			// 挑战已被消费，改用正确种类也不能再验一次。
			if err := gate.Check(ctx, both, []captcha.Kind{tc.scope.Kind}, in); codeOf(err) != string(response.CodeCaptchaInvalid) {
				t.Fatalf("replay after rejected kind must fail, got %v", err)
			}
		})
	}
}

// 策略要求的 kind 命中时正常放行；want 为空（独立 verify 端点）仍按记录分派。
func TestGateCheckAcceptsMatchingKind(t *testing.T) {
	ctx := context.Background()
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	if err := store.Save(ctx, "cap", imageScope(""), "AB12", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, admitted("image"), []captcha.Kind{captcha.KindImage},
		captcha.Input{ID: "cap", Text: "AB12"}); err != nil {
		t.Fatalf("matching kind: %v", err)
	}
	if err := store.Save(ctx, "cap2", imageScope(""), "AB12", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, admitted("image"), nil,
		captcha.Input{ID: "cap2", Text: "AB12"}); err != nil {
		t.Fatalf("empty want (standalone verify): %v", err)
	}
}

// Require 把「缺答案 / 答错」分流：缺答案 CAPTCHA_REQUIRED 且不消费挑战，
// 答错 CAPTCHA_INVALID 且消费挑战。重提才能被后续判定消费。
func TestGateRequireMissingAnswerVsInvalid(t *testing.T) {
	ctx := context.Background()
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	want := []captcha.Kind{captcha.KindImage}
	if err := store.Save(ctx, "cap", imageScope(""), "AB12", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Require(ctx, admitted("image"), want, captcha.Input{}); codeOf(err) != string(response.CodeCaptchaRequired) {
		t.Fatalf("missing answer must be CAPTCHA_REQUIRED, got %v", err)
	}
	// 缺答案不消费：同一张挑战可以随后重提。
	if err := gate.Require(ctx, admitted("image"), want,
		captcha.Input{ID: "cap", Text: "wrong"}); codeOf(err) != string(response.CodeCaptchaInvalid) {
		t.Fatalf("wrong answer must be CAPTCHA_INVALID, got %v", err)
	}
	if err := gate.Require(ctx, admitted("image"), want,
		captcha.Input{ID: "cap", Text: "AB12"}); codeOf(err) != string(response.CodeCaptchaInvalid) {
		t.Fatalf("consumed challenge must not be reusable: %v", err)
	}
	if err := gate.Require(ctx, admitted("image"), nil, captcha.Input{}); err != nil {
		t.Fatalf("empty want must be a no-op: %v", err)
	}
}

// Require 遇到「提交挑战的种类不是本次策略要求的」时必须返回 CAPTCHA_REQUIRED(kinds)
// 而不是 CAPTCHA_INVALID：客户端据此切换挑战种类（例如图像验证码常驻时风险命中
// 要求行为验证码），而不是把种类不符当成答案错误反复刷新同一种类。
// 被提交的错种类挑战照常单次消费；跨租户/已消费记录仍按无效处理，不暴露存在性。
func TestGateRequireKindMismatchAsksForRequiredKind(t *testing.T) {
	ctx := tenantCtx("t1")
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = true
	cfg.Auth.CaptchaBehaviorEnabled = true
	both := tenantadmission.NewAdmission(cfg, "", 1)
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)

	if err := store.Save(ctx, "img", imageScope("t1"), "AB12", time.Minute); err != nil {
		t.Fatal(err)
	}
	err := gate.Require(ctx, both, []captcha.Kind{captcha.KindBehavior},
		captcha.Input{ID: "img", Text: "AB12"})
	if codeOf(err) != string(response.CodeCaptchaRequired) {
		t.Fatalf("wrong-kind challenge must be CAPTCHA_REQUIRED, got %v", err)
	}
	apiErr, ok := err.(*response.APIError)
	if !ok {
		t.Fatalf("want APIError, got %T", err)
	}
	details, _ := apiErr.Details.(map[string]any)
	kinds, _ := details["kinds"].([]string)
	if len(kinds) != 1 || kinds[0] != "behavior" {
		t.Fatalf("required kinds = %#v", details["kinds"])
	}
	// 错种类挑战已被消费：同一 id 重提是无效，而不是再次要求。
	if err := gate.Require(ctx, both, []captcha.Kind{captcha.KindBehavior},
		captcha.Input{ID: "img", Text: "AB12"}); codeOf(err) != string(response.CodeCaptchaInvalid) {
		t.Fatalf("consumed wrong-kind challenge must be CAPTCHA_INVALID, got %v", err)
	}
	// 未知/过期 id 仍是 CAPTCHA_INVALID，不升格为 REQUIRED。
	if err := gate.Require(ctx, both, []captcha.Kind{captcha.KindBehavior},
		captcha.Input{ID: "absent", Text: "AB12"}); codeOf(err) != string(response.CodeCaptchaInvalid) {
		t.Fatalf("unknown challenge must stay CAPTCHA_INVALID, got %v", err)
	}
	// 反向：要求图像却提交行为挑战，同样返回 CAPTCHA_REQUIRED([image])。
	if err := store.Save(ctx, "beh", clickScope("t1"), "{}", time.Minute); err != nil {
		t.Fatal(err)
	}
	err = gate.Require(ctx, both, []captcha.Kind{captcha.KindImage},
		captcha.Input{ID: "beh", Text: "AB12"})
	if codeOf(err) != string(response.CodeCaptchaRequired) {
		t.Fatalf("behavior record for image policy must be CAPTCHA_REQUIRED, got %v", err)
	}
	// 跨租户记录不得因种类不符被升格为 REQUIRED（不暴露记录存在性）。
	if err := store.Save(ctx, "foreign", imageScope("t2"), "AB12", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Require(ctx, both, []captcha.Kind{captcha.KindBehavior},
		captcha.Input{ID: "foreign", Text: "AB12"}); codeOf(err) != string(response.CodeCaptchaInvalid) {
		t.Fatalf("cross-tenant challenge must stay CAPTCHA_INVALID, got %v", err)
	}
}
