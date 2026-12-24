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
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestLoginCaptchaKindComesFromRecord 守护降级链：挑战记录了 kind，
// 请求体不再指定类型；文本答案不能通过行为挑战，正确坐标才能通过。
func TestLoginCaptchaKindComesFromRecord(t *testing.T) {
	adm := tenantadmission.NewStubAdmission()
	cfg := domain.DefaultTenantConfig()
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
	ch, err := gate.Issue(ctx, adm.Admitted, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	scope, raw, err := caps.Take(ctx, ch.ID)
	if err != nil || raw == "" {
		t.Fatalf("read answer: %v", err)
	}
	if err := caps.Save(ctx, ch.ID, scope, raw, time.Minute); err != nil {
		t.Fatal(err)
	}

	// 制造 3 次失败，触发第 4 次的行为验证码要求。
	for i := 0; i < 3; i++ {
		postLogin(t, router, `{"identifier":"13800000001","password":"wrong"}`)
	}

	w := postLogin(t, router, `{"identifier":"13800000001","password":"Str0ng!Pass",`+
		`"captcha_id":"`+ch.ID+`","captcha_answer":"WRONG"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("text answer to behavior challenge: status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), response.CodeCaptchaInvalid) {
		t.Fatalf("want CAPTCHA_INVALID, got %s", w.Body.String())
	}

	// 挑战已被消费；签一张新的并用正确坐标提交。
	ch2, err := gate.Issue(ctx, adm.Admitted, captcha.KindBehavior)
	if err != nil {
		t.Fatal(err)
	}
	scope, raw, err = caps.Take(ctx, ch2.ID)
	if err != nil || raw == "" {
		t.Fatalf("read second answer: %v", err)
	}
	var answer2 struct {
		Points []struct{ X, Y, W, H int } `json:"points"`
	}
	if err := json.Unmarshal([]byte(raw), &answer2); err != nil || len(answer2.Points) == 0 {
		t.Fatalf("decode second answer: %v", err)
	}
	pts := make([]captcha.Point, 0, len(answer2.Points))
	for _, pt := range answer2.Points {
		pts = append(pts, captcha.Point{X: pt.X, Y: pt.Y})
	}
	ptsJSON, _ := json.Marshal(pts)
	if err := caps.Save(ctx, ch2.ID, scope, raw, time.Minute); err != nil {
		t.Fatal(err)
	}
	w = postLogin(t, router, `{"identifier":"13800000001","password":"Str0ng!Pass",`+
		`"captcha_id":"`+ch2.ID+`","captcha_points":`+string(ptsJSON)+`}`)
	if w.Code != http.StatusOK {
		t.Fatalf("correct coordinates: status = %d, body = %s", w.Code, w.Body.String())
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
