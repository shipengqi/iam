package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
)

// TestLoginCaptchaModeComesFromTenant 守护 C1 降级链的下半段：
// 租户配 behavior 时，即便请求体写 captcha_mode=image 且提交的是 image 文本答案，
// /auth/login 也必须按权威 mode 拒绝；带正确坐标则通过。
func TestLoginCaptchaModeComesFromTenant(t *testing.T) {
	adm := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.CaptchaMode = "behavior"
	adm.SetAdmitted(tenantadmission.NewAdmission(cfg, "", 1))

	users := newMemStore()
	addUser(users, "13800000001", "Str0ng!Pass")
	caps := captcha.NewMemoryStore()
	gate := captcha.NewGate(caps)
	lockCfg := cfg.Login
	locks := lockout.NewService(lockout.NewMemoryStore(), lockout.Policy{
		MaxFailures: lockCfg.MaxFailures, LockDuration: time.Minute,
	})
	uc := usecase.NewAuthUsecase(users, users, caps, locks, adm)
	router := handler.NewRouter(uc, ratelimit.NewNoop())

	ctx := domain.WithTenant(context.Background(), "t_1")
	ch, err := gate.Issue(ctx, adm.Admitted)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := caps.VerifyWithValue(ctx, ch.ID)
	if err != nil || raw == "" {
		t.Fatalf("read answer: %v", err)
	}
	// 制造 3 次失败，触发第 4 次的验证码要求。
	for i := 0; i < 3; i++ {
		postLogin(t, router, `{"identifier":"13800000001","password":"wrong"}`)
	}

	// 请求体谎称 image：必须被拒（权威 mode 是 behavior）。
	w := postLogin(t, router, `{"identifier":"13800000001","password":"Str0ng!Pass",`+
		`"captcha_id":"`+ch.ID+`","captcha_mode":"image","captcha_answer":"WRONG"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("body mode downgrade: status = %d, body = %s", w.Code, w.Body.String())
	}

	// 挑战已被消费；签一张新的，用正确坐标 + 同样的 body mode=image 提交必须通过。
	ch2, err := gate.Issue(ctx, adm.Admitted)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = caps.VerifyWithValue(ctx, ch2.ID)
	if err != nil || raw == "" {
		t.Fatalf("read second answer: %v", err)
	}
	var answer2 struct {
		Points []struct{ X, Y, W, H int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer2); err != nil || len(answer2.Points) == 0 {
		t.Fatalf("decode second answer: %v", err)
	}
	p2 := answer2.Points[0]
	if err := caps.Save(ctx, ch2.ID, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	w = postLogin(t, router, `{"identifier":"13800000001","password":"Str0ng!Pass",`+
		`"captcha_id":"`+ch2.ID+`","captcha_mode":"image","captcha_x":`+itoa(p2.X)+`,"captcha_y":`+itoa(p2.Y)+`}`)
	if w.Code != http.StatusOK {
		t.Fatalf("correct coordinates with body mode=image: status = %d, body = %s", w.Code, w.Body.String())
	}
}

func postLogin(t *testing.T, h http.Handler, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t_1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
