package captcha_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/loginrisk"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func admitted(mode string) *tenantadmission.Admission {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = mode == "image"
	cfg.Auth.CaptchaBehaviorEnabled = mode == "behavior"
	return tenantadmission.NewAdmission(cfg, "", 1)
}

// Issue 只签发服务端指定的 kind，且该 kind 必须在租户配置中启用。
func TestGateIssueByKind(t *testing.T) {
	ctx := context.Background()
	for kind, want := range map[captcha.Kind]captcha.Kind{
		captcha.KindImage: captcha.KindImage, captcha.KindBehavior: captcha.KindBehavior,
	} {
		store := captcha.NewMemoryStore()
		ch, err := captcha.NewGate(store).Issue(ctx, admitted(string(want)), kind)
		if err != nil {
			t.Fatal(err)
		}
		if ch.Kind != want || ch.ID == "" {
			t.Fatalf("%s: challenge = %+v", kind, ch)
		}
		if want == captcha.KindImage && ch.Data == "" {
			t.Fatalf("%s: missing image data", kind)
		}
		if want == captcha.KindBehavior && (ch.Image == "" || ch.Thumb == "" || ch.Prompt == "") {
			t.Fatalf("%s: incomplete challenge: %+v", kind, ch)
		}
		if got, _, _ := store.Take(ctx, ch.ID); got.Kind != kind {
			t.Fatalf("%s: stored kind = %q", kind, got.Kind)
		}
	}
}

func TestGateIssueDisabledKindIsRejected(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaBehaviorEnabled = false
	adm := tenantadmission.NewAdmission(cfg, "", 1)
	_, err := captcha.NewGate(captcha.NewMemoryStore()).Issue(context.Background(), adm, captcha.KindBehavior)
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeCaptchaKindDisabled {
		t.Fatalf("disabled kind must be rejected: %v", err)
	}
}

// Issue 遇到未装配/未准入时 fail-closed，不猜默认配置签发挑战。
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
			_, err := tc.gate.Issue(ctx, tc.adm, captcha.KindImage)
			var apiErr *response.APIError
			if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable {
				t.Fatalf("want 503, got %v", err)
			}
		})
	}
}

// 行为挑战的答案不能降级成图像文本答案，反之亦然。
func TestGateKindCannotDowngrade(t *testing.T) {
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	ch, err := gate.Issue(context.Background(), admitted("behavior"), captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	_, raw, _ := store.Take(context.Background(), ch.ID)
	var answer struct {
		Points []struct{ X, Y, W, H int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil || len(answer.Points) == 0 {
		t.Fatalf("decode answer: %v", err)
	}
	points := make([]captcha.Point, 0, len(answer.Points))
	for _, pt := range answer.Points {
		points = append(points, captcha.Point{X: pt.X, Y: pt.Y})
	}
	p := answer.Points[0]
	rearm(t, store, ch.ID, clickScope(""), raw)
	err = gate.Check(context.Background(), admitted("behavior"), nil, captcha.Input{ID: ch.ID, Text: "any-text"})
	if !isValidation(err) {
		t.Fatalf("downgrade attempt must be rejected: %v", err)
	}
	// 多目标点选只传单个 (X, Y) 必须被拒绝，不能绕过剩余目标点。
	if len(points) > 1 {
		rearm(t, store, ch.ID, clickScope(""), raw)
		if err := gate.Check(context.Background(), admitted("behavior"), nil, captcha.Input{
			ID: ch.ID, X: p.X, Y: p.Y,
		}); !isValidation(err) {
			t.Fatalf("single-point submission for multi-point click challenge must be rejected: %v", err)
		}
	}
	rearm(t, store, ch.ID, clickScope(""), raw)
	if err := gate.Check(context.Background(), admitted("behavior"), nil, captcha.Input{
		ID: ch.ID, Points: points,
	}); err != nil {
		t.Fatalf("correct coordinate: %v", err)
	}

	// 图像挑战不能提交坐标蒙混过关。
	if err := store.Save(context.Background(), "img", imageScope(""), "AB12", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(context.Background(), admitted("image"), nil, captcha.Input{ID: "img", X: p.X, Y: p.Y}); !isValidation(err) {
		t.Fatalf("image challenge must require text: %v", err)
	}
}

// 挑战签发后该 kind 被关闭：已签发的挑战也必须校验失败。
func TestGateKindDisabledAfterIssue(t *testing.T) {
	store := captcha.NewMemoryStore()
	gate := captcha.NewGate(store)
	if err := store.Save(context.Background(), "img", imageScope(""), "AB12", time.Minute); err != nil {
		t.Fatal(err)
	}
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = false
	adm := tenantadmission.NewAdmission(cfg, "", 1)
	if err := gate.Check(context.Background(), adm, nil, captcha.Input{ID: "img", Text: "AB12"}); !isValidation(err) {
		t.Fatalf("disabled-after-issue must be invalid: %v", err)
	}
}

// Required 是入口矩阵的唯一决策点。
func TestRequiredEntryMatrix(t *testing.T) {
	both := domain.DefaultTenantConfig()
	both.Auth.CaptchaImageEnabled = true
	both.Auth.CaptchaBehaviorEnabled = true
	if got := captcha.Required(captcha.EntryLogin, both, loginrisk.Verdict{}); len(got) != 1 || got[0] != captcha.KindImage {
		t.Fatalf("baseline image = %v", got)
	}
	if got := captcha.Required(captcha.EntryLogin, both, loginrisk.Verdict{Challenge: true}); len(got) != 1 || got[0] != captcha.KindBehavior {
		t.Fatalf("risk upgrade = %v", got)
	}
	for _, entry := range []captcha.Entry{
		captcha.EntryPasswordReset, captcha.EntryRegister, captcha.EntryResendVerification, captcha.EntryRebind,
	} {
		got := captcha.Required(entry, domain.DefaultTenantConfig(), loginrisk.Verdict{})
		if len(got) != 1 || got[0] != captcha.KindBehavior {
			t.Fatalf("%s default = %v", entry, got)
		}
		off := domain.DefaultTenantConfig()
		off.Auth.CaptchaBehaviorEnabled = false
		off.Auth.CaptchaImageEnabled = false
		got = captcha.Required(entry, off, loginrisk.Verdict{})
		if len(got) != 1 || got[0] != captcha.KindImage {
			t.Fatalf("%s fail-closed = %v", entry, got)
		}
	}
	none := domain.DefaultTenantConfig()
	none.Auth.CaptchaImageEnabled = false
	none.Auth.CaptchaBehaviorEnabled = false
	if got := captcha.Required(captcha.EntryLogin, none, loginrisk.Verdict{}); len(got) != 0 {
		t.Fatalf("login with both off = %v", got)
	}
}

func isValidation(err error) bool {
	var apiErr *response.APIError
	return errors.As(err, &apiErr) && apiErr.Code == response.CodeCaptchaInvalid
}
