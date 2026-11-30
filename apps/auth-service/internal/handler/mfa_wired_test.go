package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/pquerna/otp/totp"
)

func doJSONCookie(t *testing.T, h http.Handler, method, path, body, tenant, cookieID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	if cookieID != "" {
		req.AddCookie(&http.Cookie{Name: "iam_sso", Value: cookieID})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// TestMfaEnrollAndVerifyWithSession 覆盖真实 MFA 接线：SSO 会话 → 绑定 TOTP → 生成动态码 → 校验通过。
func TestMfaEnrollAndVerifyWithSession(t *testing.T) {
	users := newMemStore()
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy())
	uc := usecase.NewAuthUsecase(users, users, caps, lock, tenantadmission.NewStubAdmission())
	router := handler.NewRouter(uc, captcha.NewGenerator(), caps, ratelimit.NewNoop())

	sessions := sso.NewMemoryStore()
	sess, err := sessions.Create(context.Background(), "t_1", "u1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	manager := mfa.NewManager("IAM", mfa.NewMemorySecretStore())
	router.SetMFA(manager, handler.NewMFASubject(sessions))

	// 1) 绑定：需要有效 SSO Cookie。
	w := doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/enroll", `{}`, "t_1", sess.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("enroll status=%d body=%s", w.Code, w.Body.String())
	}
	var env struct {
		Success bool           `json:"success"`
		Data    mfa.Enrollment `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Data.Secret == "" || len(env.Data.RecoveryCodes) == 0 {
		t.Fatalf("invalid enrollment: %+v", env.Data)
	}

	// 2) 生成当前时间窗口的动态码。
	code, err := totp.GenerateCode(env.Data.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	confirm := doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/confirm", `{"code":"`+code+`"}`, "t_1", sess.ID)
	if confirm.Code != http.StatusOK {
		t.Fatalf("confirmation status=%d", confirm.Code)
	}
	code, _ = totp.GenerateCode(env.Data.Secret, time.Now().Add(30*time.Second))
	// 3) 校验：同一个会话下的动态码必须通过。
	w = doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"`+code+`"}`, "t_1", sess.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", w.Code, w.Body.String())
	}
	var okEnv struct {
		Success bool                   `json:"success"`
		Data    map[string]interface{} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &okEnv)
	if !okEnv.Success || okEnv.Data["verified"] != true {
		t.Fatalf("expected verified=true, body=%s", w.Body.String())
	}

	// 4) 错误码必须被拒绝。
	w = doJSONCookie(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"000000"}`, "t_1", sess.ID)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("wrong code status=%d body=%s", w.Code, w.Body.String())
	}
}

// TestMfaRequiresSession 无 SSO Cookie 时 MFA 端点必须拒绝。
func TestMfaRequiresSession(t *testing.T) {
	users := newMemStore()
	caps := captcha.NewMemoryStore()
	lock := lockout.NewService(lockout.NewMemoryStore(), lockout.DefaultPolicy())
	uc := usecase.NewAuthUsecase(users, users, caps, lock, tenantadmission.NewStubAdmission())
	router := handler.NewRouter(uc, captcha.NewGenerator(), caps, ratelimit.NewNoop())
	manager := mfa.NewManager("IAM", mfa.NewMemorySecretStore())
	router.SetMFA(manager, handler.NewMFASubject(sso.NewMemoryStore()))

	w := doJSON(t, router, "POST", "/api/v1/auth/mfa/verify", `{"code":"123456"}`, "t_1")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}
