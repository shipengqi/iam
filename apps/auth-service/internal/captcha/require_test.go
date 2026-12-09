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
		stored captcha.Kind
		want   []captcha.Kind
		answer captcha.Input
	}{
		{
			name:   "image record cannot satisfy behavior requirement",
			stored: captcha.KindImage, want: []captcha.Kind{captcha.KindBehavior},
			answer: captcha.Input{Text: "AB12"},
		},
		{
			name:   "behavior record cannot satisfy image requirement",
			stored: captcha.KindBehavior, want: []captcha.Kind{captcha.KindImage},
			answer: captcha.Input{Text: "AB12"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := captcha.NewMemoryStore()
			if err := store.Save(ctx, "cap", tc.stored, "AB12", time.Minute); err != nil {
				t.Fatal(err)
			}
			gate := captcha.NewGate(store)
			in := tc.answer
			in.ID = "cap"
			if err := gate.Check(ctx, both, tc.want, in); codeOf(err) != string(response.CodeCaptchaInvalid) {
				t.Fatalf("mismatched kind must be CAPTCHA_INVALID, got %v", err)
			}
			// 挑战已被消费，改用正确种类也不能再验一次。
			if err := gate.Check(ctx, both, []captcha.Kind{tc.stored}, in); codeOf(err) != string(response.CodeCaptchaInvalid) {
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
	if err := store.Save(ctx, "cap", captcha.KindImage, "AB12", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(ctx, admitted("image"), []captcha.Kind{captcha.KindImage},
		captcha.Input{ID: "cap", Text: "AB12"}); err != nil {
		t.Fatalf("matching kind: %v", err)
	}
	if err := store.Save(ctx, "cap2", captcha.KindImage, "AB12", time.Minute); err != nil {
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
	if err := store.Save(ctx, "cap", captcha.KindImage, "AB12", time.Minute); err != nil {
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
