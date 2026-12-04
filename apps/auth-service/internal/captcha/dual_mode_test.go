package captcha_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func admitted(mode string) *tenantadmission.Admission {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaMode = mode
	return tenantadmission.NewAdmission(cfg, "", 1)
}

func TestParseMode(t *testing.T) {
	if captcha.ParseMode("behavior") != captcha.ModeBehavior {
		t.Fatal("behavior mode")
	}
	if captcha.ParseMode("image") != captcha.ModeImage {
		t.Fatal("image mode")
	}
	if captcha.ParseMode("unknown") != captcha.ModeImage {
		t.Fatal("unknown should default to image")
	}
}

// Issue 只按已准入配置的 mode 签发；调用方交不出 mode 参数。
func TestGateIssueByAdmittedMode(t *testing.T) {
	ctx := context.Background()
	for mode, want := range map[string]captcha.Mode{"image": captcha.ModeImage, "behavior": captcha.ModeBehavior} {
		store := captcha.NewMemoryStore()
		ch, err := captcha.NewGate(store).Issue(ctx, admitted(mode))
		if err != nil {
			t.Fatal(err)
		}
		if ch.Mode != want || ch.ID == "" {
			t.Fatalf("%s: challenge = %+v", mode, ch)
		}
		if want == captcha.ModeImage && ch.Data == "" {
			t.Fatalf("%s: missing image data", mode)
		}
		if want == captcha.ModeBehavior && (ch.Image == "" || ch.Thumb == "" || ch.Prompt == "") {
			t.Fatalf("%s: incomplete challenge: %+v", mode, ch)
		}
		if answer, _ := store.VerifyWithValue(ctx, ch.ID); answer == "" {
			t.Fatalf("%s: answer not stored", mode)
		}
	}
}

// Issue 遇到未装配/未准入时 fail-closed，不猜默认 mode 签发挑战。
func TestGateIssueRequiresAdmissionAndStore(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		gate *captcha.Gate
		adm  *tenantadmission.Admission
	}{
		{"nil admission", captcha.NewGate(captcha.NewMemoryStore()), nil},
		{"nil store", captcha.NewGate(nil), admitted("image")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.gate.Issue(ctx, tc.adm)
			var apiErr *response.APIError
			if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
				t.Fatalf("want 503, got %v", err)
			}
		})
	}
}

// 租户配 behavior 时，请求体 captcha_mode="image" 与 image 文本答案
// 都不能把校验降级成 image。mode 只从 Admission 读。
func TestGateBehaviorModeIgnoresDowngradeAttempt(t *testing.T) {
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	ch, err := gate.Issue(context.Background(), admitted("behavior"))
	if err != nil {
		t.Fatal(err)
	}
	// 取出正确答案坐标，存回供 Check 消费。
	raw, err := store.VerifyWithValue(context.Background(), ch.ID)
	if err != nil || raw == "" {
		t.Fatalf("read answer: %v", err)
	}
	var answer struct {
		Points []struct{ X, Y, W, H int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil || len(answer.Points) == 0 {
		t.Fatalf("decode answer: %v", err)
	}
	p := answer.Points[0]
	if err := store.Save(context.Background(), ch.ID, raw, time.Minute); err != nil {
		t.Fatal(err)
	}

	// 即使请求体写 mode=image 且提交文本答案，权威 mode 仍是 behavior。
	err = gate.Check(context.Background(), admitted("behavior"), captcha.Input{ID: ch.ID, Text: "any-text"})
	if !isValidation(err) {
		t.Fatalf("downgrade attempt must be 400 VALIDATION, got %v", err)
	}
	// 行为答案正确则通过。
	if err := store.Save(context.Background(), ch.ID, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(context.Background(), admitted("behavior"), captcha.Input{
		ID: ch.ID, X: p.X, Y: p.Y,
	}); err != nil {
		t.Fatalf("correct coordinate: %v", err)
	}
}

func isValidation(err error) bool {
	var apiErr *response.APIError
	return errors.As(err, &apiErr) && apiErr.Code == response.CodeValidation
}
