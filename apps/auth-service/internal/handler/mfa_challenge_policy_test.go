package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// fixedChallengePolicy 是测试用租户策略来源：恒定返回给定策略。
type fixedChallengePolicy struct {
	policy mfachallenge.Policy
	err    error
}

func (f fixedChallengePolicy) ChallengePolicy(context.Context, string) (mfachallenge.Policy, error) {
	if f.err != nil {
		return mfachallenge.Policy{}, f.err
	}
	return f.policy, nil
}

// detailsOf 解出错误信封的 details，失败即终止用例。
func detailsOf(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var env response.ErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode envelope: %v (%s)", err, body)
	}
	details, ok := env.Error.Details.(map[string]any)
	if !ok {
		t.Fatalf("details = %T (%s)", env.Error.Details, body)
	}
	return details
}

// 租户配置的 TTL 必须出现在登录响应的 expires_in 上，而不是常量 300。
func TestMFAChallengeUsesTenantTTL(t *testing.T) {
	f := newNeedsMFAFixtureWith(t, true, true,
		mfachallenge.WithPolicySource(fixedChallengePolicy{
			policy: mfachallenge.Policy{TTL: 90 * time.Second, MaxAttempts: 5},
		}))

	w := f.login(t, "t_1")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("login status=%d body=%s", w.Code, w.Body.String())
	}
	details := detailsOf(t, w.Body.Bytes())
	if details["expires_in"] != float64(90) {
		t.Fatalf("expires_in = %v, want 90", details["expires_in"])
	}
}

// 租户配置的失败上限必须在续试链路上生效：上限 2 时第一次输错即作废。
func TestMFAChallengeUsesTenantAttemptLimit(t *testing.T) {
	f := newNeedsMFAFixtureWith(t, true, true,
		mfachallenge.WithPolicySource(fixedChallengePolicy{
			policy: mfachallenge.Policy{TTL: 300 * time.Second, MaxAttempts: 2},
		}))

	details := detailsOf(t, f.login(t, "t_1").Body.Bytes())
	token, _ := details["mfa_token"].(string)
	if token == "" {
		t.Fatalf("mfa_token missing: %v", details)
	}

	// 上限 2：第 1 次输错仍可续试，attempts_left 为 1。
	first := f.verify(t, "t_1", token, "999999")
	if first.Code != http.StatusBadRequest {
		t.Fatalf("first failure status=%d body=%s", first.Code, first.Body.String())
	}
	firstDetails := detailsOf(t, first.Body.Bytes())
	if firstDetails["attempts_left"] != float64(1) {
		t.Fatalf("attempts_left = %v, want 1", firstDetails["attempts_left"])
	}
	next, _ := firstDetails["mfa_token"].(string)
	if next == "" || next == token {
		t.Fatalf("retry token = %q, want a fresh token", next)
	}

	// 第 2 次输错达到上限：401，且不再下发 token。
	second := f.verify(t, "t_1", next, "999999")
	if second.Code != http.StatusUnauthorized {
		t.Fatalf("exhausted status=%d body=%s", second.Code, second.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(second.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeInvalidMFAChallenge {
		t.Fatalf("code = %q, want INVALID_MFA_CHALLENGE", env.Error.Code)
	}
	if details, _ := env.Error.Details.(map[string]any); details != nil && details["mfa_token"] != nil {
		t.Fatalf("exhausted challenge must not hand out a token: %v", details)
	}
}

// 策略读取失败必须让登录失败（fail-closed），不能静默用默认策略签发挑战。
func TestMFAChallengePolicyFailureBlocksLogin(t *testing.T) {
	f := newNeedsMFAFixtureWith(t, true, true,
		mfachallenge.WithPolicySource(fixedChallengePolicy{
			err: response.NewAPIError(response.CodeStateUnavailable, "tenant state unavailable", nil),
		}))

	w := f.login(t, "t_1")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s, want 503", w.Code, w.Body.String())
	}
}
