package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestLoginSwitchesFromImageToBehaviorCaptcha 回归「图像验证码常驻 + 风险命中
// 要求行为验证码」的死锁：前 3 次密码错误（图像验证码均正确）累计到阈值，
// 第 4 次即使仍带着正确的图像挑战，也必须返回 CAPTCHA_REQUIRED(kinds=behavior)
// 而不是 CAPTCHA_INVALID，客户端才能弹出行为验证码并完成登录。
func TestLoginSwitchesFromImageToBehaviorCaptcha(t *testing.T) {
	adm := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaImageEnabled = true
	cfg.Auth.CaptchaBehaviorEnabled = true
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))

	users := newMemStore()
	addUser(users, "13800000001", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	gate := captcha.NewGate(caps)
	locks := lockout.NewService(lockout.NewMemoryBackend(), lockout.DefaultRetention)
	uc := testsupport.AuthUsecase(users, users, caps, locks, adm)
	router := testsupport.AuthRouter(uc, ratelimit.NewNoop())
	ctx := domain.WithTenant(context.Background(), "t_1")

	// 签发图像挑战并把答案写回（Take 读取会消费记录），模拟页面上尚未使用的挑战。
	issueImage := func() (string, string) {
		t.Helper()
		ch, err := gate.Issue(ctx, adm.Admitted, captcha.KindImage)
		if err != nil {
			t.Fatal(err)
		}
		scope, raw, err := caps.Take(ctx, ch.ID)
		if err != nil || raw == "" {
			t.Fatalf("read image answer: %v", err)
		}
		if err := caps.Save(ctx, ch.ID, scope, raw, time.Minute); err != nil {
			t.Fatal(err)
		}
		return ch.ID, raw
	}

	// 1~3 次：图像验证码正确、密码错误 → 失败次数累计到阈值 3。
	for i := 0; i < 3; i++ {
		id, ans := issueImage()
		w := postLogin(t, router, `{"identifier":"13800000001","password":"wrong",`+
			`"captcha_id":"`+id+`","captcha_answer":"`+ans+`"}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), string(response.CodeValidation)) {
			t.Fatalf("failure %d: status = %d, body = %s", i+1, w.Code, w.Body.String())
		}
	}

	// 第 4 次：图像验证码仍然正确，但风险已命中 → 要求行为验证码，而不是答错。
	id, ans := issueImage()
	w := postLogin(t, router, `{"identifier":"13800000001","password":"Str0ng!Pass",`+
		`"captcha_id":"`+id+`","captcha_answer":"`+ans+`"}`)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), response.CodeCaptchaRequired) {
		t.Fatalf("4th attempt with image challenge: status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"behavior"`) {
		t.Fatalf("CAPTCHA_REQUIRED must carry kinds=[behavior], body = %s", w.Body.String())
	}

	// 完成服务端要求的行为挑战后重提：登录成功。
	ch, err := gate.Issue(ctx, adm.Admitted, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	scope, raw, err := caps.Take(ctx, ch.ID)
	if err != nil || raw == "" {
		t.Fatalf("read behavior answer: %v", err)
	}
	var answer struct {
		Points []struct{ X, Y, W, H int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer); err != nil || len(answer.Points) == 0 {
		t.Fatalf("decode behavior answer: %v", err)
	}
	if err := caps.Save(ctx, ch.ID, scope, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	pts := make([]captcha.Point, 0, len(answer.Points))
	for _, pt := range answer.Points {
		pts = append(pts, captcha.Point{X: pt.X, Y: pt.Y})
	}
	ptsJSON, _ := json.Marshal(pts)
	w = postLogin(t, router, `{"identifier":"13800000001","password":"Str0ng!Pass",`+
		`"captcha_id":"`+ch.ID+`","captcha_points":`+string(ptsJSON)+`}`)
	if w.Code != http.StatusOK {
		t.Fatalf("behavior challenge completes login: status = %d, body = %s", w.Code, w.Body.String())
	}
}
