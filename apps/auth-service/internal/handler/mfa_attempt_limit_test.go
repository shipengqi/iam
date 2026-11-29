package handler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/pquerna/otp/totp"
)

func mfaRetryToken(t *testing.T, w *httptest.ResponseRecorder, wantLeft int) string {
	t.Helper()
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	details, ok := env.Error.Details.(map[string]any)
	if !ok {
		t.Fatalf("details = %T (%s)", env.Error.Details, w.Body.String())
	}
	token, ok := details["mfa_token"].(string)
	if !ok || token == "" {
		t.Fatalf("mfa_token missing: %v", details)
	}
	if details["attempts_left"] != float64(wantLeft) {
		t.Fatalf("attempts_left = %v, want %d", details["attempts_left"], wantLeft)
	}
	return token
}

// TestMFAAttemptLimit 守护 per-session 上限：前 MaxAttempts-1 次输错各返回
// 一个新 token 供续试，第 MaxAttempts 次输错作废挑战，必须重新输密码。
func TestMFAAttemptLimit(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	token := needMFAtoken(t, f.login(t, "t_1"))
	seen := map[string]bool{token: true}

	for i := 0; i < mfachallenge.MaxAttempts-1; i++ {
		next := mfaRetryToken(t, f.verify(t, "t_1", token, "999999"), mfachallenge.MaxAttempts-i-1)
		if seen[next] {
			t.Fatalf("attempt %d reused token %q", i, next)
		}
		seen[next] = true
		token = next
	}

	w := f.verify(t, "t_1", token, "999999")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("exhausted challenge status=%d body=%s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeInvalidMFAChallenge {
		t.Fatalf("code = %q, want INVALID_MFA_CHALLENGE; body=%s", env.Error.Code, w.Body.String())
	}
	if details, _ := env.Error.Details.(map[string]any); details != nil && details["mfa_token"] != nil {
		t.Fatalf("exhausted challenge must not hand out a retry token: %v", details)
	}
}

// TestMFARetryTokenCanSucceed 验证续试 token 是真凭据：输错一次后拿新 token
// 输入正确 TOTP 必须能签发会话，旧 token 则已失效。
func TestMFARetryTokenCanSucceed(t *testing.T) {
	f := newNeedsMFAFixture(t, true, true)
	oldToken := needMFAtoken(t, f.login(t, "t_1"))
	newToken := mfaRetryToken(t, f.verify(t, "t_1", oldToken, "999999"), mfachallenge.MaxAttempts-1)

	// 旧 token 已被 GETDEL 消费，不可用。
	if w := f.verify(t, "t_1", oldToken, "000000"); w.Code != http.StatusUnauthorized {
		t.Fatalf("consumed token must fail: status=%d body=%s", w.Code, w.Body.String())
	}

	code, err := totp.GenerateCode(f.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if w := f.verify(t, "t_1", newToken, code); w.Code != http.StatusOK {
		t.Fatalf("retry token with correct code must succeed: status=%d body=%s", w.Code, w.Body.String())
	}
}
