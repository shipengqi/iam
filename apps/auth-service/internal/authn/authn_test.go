package authn_test

import (
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
)

func passwordContext() authn.Context {
	return authn.NewContext("t_1", "u1", 3, time.Now().Add(-time.Minute).UTC(), authn.MethodPassword)
}

var requireMFA = authn.Requirement{RequireMFA: true}

func TestEvaluatePasswordOnly(t *testing.T) {
	// 未要求 MFA：密码即完成，保证等级为单因子。
	got := authn.Evaluate(passwordContext(), authn.Requirement{}, authn.Factors{Password: true, TOTP: true})
	if !got.Complete() || got.Assurance != authn.AssuranceSingle {
		t.Fatalf("decision = %+v", got)
	}
}

// TestC34PasswordOnlyDoesNotCompleteMFA：用户拥有因子，但本次只验证了密码，
// 当前要求 MFA 时只能算「还差一个因子」。
func TestC34PasswordOnlyDoesNotCompleteMFA(t *testing.T) {
	got := authn.Evaluate(passwordContext(), requireMFA, authn.Factors{Password: true, TOTP: true})
	if got.State != authn.StateNeedsFactor {
		t.Fatalf("state = %v, want needs_factor", got.State)
	}
	if len(got.Available) != 1 || got.Available[0] != authn.FactorTOTP {
		t.Fatalf("available = %v, want [totp]", got.Available)
	}
}

// TestC03OnlyOwnedFactorsAreOffered：只有 Passkey 的用户不能被要求 TOTP。
func TestC03OnlyOwnedFactorsAreOffered(t *testing.T) {
	got := authn.Evaluate(passwordContext(), requireMFA, authn.Factors{Password: true, WebAuthn: true})
	if got.State != authn.StateNeedsFactor || len(got.Available) != 1 || got.Available[0] != authn.FactorWebAuthn {
		t.Fatalf("decision = %+v, want webauthn only", got)
	}
}

func TestPasswordPlusHoldingFactorCompletesMFA(t *testing.T) {
	for _, method := range []string{authn.MethodTOTP, authn.MethodWebAuthn} {
		c := passwordContext().Verified(method, time.Now().UTC(), false)
		got := authn.Evaluate(c, requireMFA, authn.Factors{Password: true})
		if !got.Complete() || got.Assurance != authn.AssuranceMulti {
			t.Fatalf("%s: decision = %+v", method, got)
		}
	}
}

// TestC40PasskeyUVAloneSatisfiesMFA 与仅 UP 的断言必须区分：
// 本次 UV 成立时独立 Passkey 即满足 MFA；仅 UP 时不构成完成。
func TestC40PasskeyUVAloneSatisfiesMFA(t *testing.T) {
	uv := authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodWebAuthn)
	uv.UserVerified = true
	if got := authn.Evaluate(uv, requireMFA, authn.Factors{WebAuthn: true}); !got.Complete() {
		t.Fatalf("UV assertion must complete MFA: %+v", got)
	}

	up := authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodWebAuthn)
	got := authn.Evaluate(up, requireMFA, authn.Factors{Password: true, WebAuthn: true})
	if got.State != authn.StateNeedsFactor {
		t.Fatalf("UP-only assertion must not complete MFA: %+v", got)
	}
	// 已断言过 webauthn 但没有 UV：允许再断言一次以取得本次 UV。
	if len(got.Available) != 2 || got.Available[0] != authn.FactorPassword || got.Available[1] != authn.FactorWebAuthn {
		t.Fatalf("available = %v, want [password webauthn]", got.Available)
	}
}

// TestForcedMFAWithoutFactorsNeedsEnrollment：没有任何可用因子时进入受限绑定，
// 而不是返回「联系管理员」式的死锁。
func TestForcedMFAWithoutFactorsNeedsEnrollment(t *testing.T) {
	got := authn.Evaluate(passwordContext(), requireMFA, authn.Factors{Password: true})
	if got.State != authn.StateNeedsEnrollment {
		t.Fatalf("state = %v, want needs_enrollment", got.State)
	}
}

// TestRecoveryCodeAlwaysNeedsRebinding：恢复码成功也不等于完成 MFA。
func TestRecoveryCodeAlwaysNeedsRebinding(t *testing.T) {
	c := passwordContext().Verified(authn.MethodRecoveryCode, time.Now().UTC(), false)
	got := authn.Evaluate(c, authn.Requirement{}, authn.Factors{Password: true, TOTP: true})
	if got.State != authn.StateNeedsRecovery {
		t.Fatalf("state = %v, want needs_recovery", got.State)
	}
	// 重新绑定并确认新因子后，恢复码被移除，证据是密码 + 新因子。
	rebuilt := c.Without(authn.MethodRecoveryCode).Verified(authn.MethodTOTP, time.Now().UTC(), false)
	if got := authn.Evaluate(rebuilt, requireMFA, authn.Factors{Password: true}); !got.Complete() {
		t.Fatalf("rebound context must complete: %+v", got)
	}
}

// TestFederatedAloneIsSingleFactor：外部身份不自动证明本地 MFA（映射默认关闭）。
func TestFederatedAloneIsSingleFactor(t *testing.T) {
	c := authn.NewContext("t_1", "u1", 1, time.Now().UTC(), authn.MethodFederated)
	got := authn.Evaluate(c, requireMFA, authn.Factors{Password: true, TOTP: true})
	if got.State != authn.StateNeedsFactor {
		t.Fatalf("state = %v, want needs_factor", got.State)
	}
}

// TestC36SupplementKeepsOriginalAuthTime：补充因子不把原认证时间改成「刚刚」。
func TestC36SupplementKeepsOriginalAuthTime(t *testing.T) {
	original := time.Now().Add(-time.Hour).UTC()
	c := authn.NewContext("t_1", "u1", 1, original, authn.MethodPassword)
	upgraded := c.Verified(authn.MethodTOTP, time.Now().UTC(), false)
	if !upgraded.AuthTime.Equal(original) {
		t.Fatalf("auth_time = %v, want %v", upgraded.AuthTime, original)
	}
	if len(upgraded.Methods) != 2 {
		t.Fatalf("methods = %v", upgraded.Methods)
	}
	// 重复验证同一方法不产生重复条目。
	if again := upgraded.Verified(authn.MethodTOTP, time.Now().UTC(), false); len(again.Methods) != 2 {
		t.Fatalf("duplicate method appended: %v", again.Methods)
	}
}

func TestValidateRejectsIncompleteContext(t *testing.T) {
	if err := (authn.Context{}).Validate(); !errors.Is(err, authn.ErrIncomplete) {
		t.Fatalf("empty context = %v", err)
	}
	if err := authn.NewContext("t_1", "u1", 0, time.Now(), authn.MethodPassword).Validate(); !errors.Is(err, authn.ErrIncomplete) {
		t.Fatal("missing credential generation must be rejected")
	}
	if err := passwordContext().Validate(); err != nil {
		t.Fatalf("password context must be valid: %v", err)
	}
}

func TestCloneDoesNotShareMethods(t *testing.T) {
	c := passwordContext()
	clone := c.Clone()
	clone.Methods[0] = "tampered"
	if c.Methods[0] == "tampered" {
		t.Fatal("Clone must not share the methods slice")
	}
}

func TestAllowedFactorsFilterAvailability(t *testing.T) {
	f := authn.Factors{Password: true, TOTP: true, WebAuthn: true}
	got := authn.Evaluate(passwordContext(), authn.Requirement{
		RequireMFA:     true,
		AllowedFactors: []string{authn.FactorWebAuthn},
	}, f)
	if got.State != authn.StateNeedsFactor || len(got.Available) != 1 || got.Available[0] != authn.FactorWebAuthn {
		t.Fatalf("decision = %+v, want webauthn only", got)
	}
}

func TestAllowedFactorsBlockVerifiedTOTP(t *testing.T) {
	// 策略关闭 TOTP 后，本次已验证的 TOTP 不能构成多因子完成；
	// 用户没有其他允许因子时进入受限绑定，而不是降级放行。
	c := passwordContext().Verified(authn.MethodTOTP, time.Now().UTC(), false)
	got := authn.Evaluate(c, authn.Requirement{
		RequireMFA:     true,
		AllowedFactors: []string{authn.FactorWebAuthn},
	}, authn.Factors{Password: true, TOTP: true})
	if got.State != authn.StateNeedsEnrollment {
		t.Fatalf("decision = %+v, want needs_enrollment when TOTP disallowed", got)
	}
	// 有 WebAuthn 时改为要求该因子。
	got = authn.Evaluate(c, authn.Requirement{
		RequireMFA:     true,
		AllowedFactors: []string{authn.FactorWebAuthn},
	}, authn.Factors{Password: true, TOTP: true, WebAuthn: true})
	if got.State != authn.StateNeedsFactor || len(got.Available) != 1 || got.Available[0] != authn.FactorWebAuthn {
		t.Fatalf("decision = %+v, want webauthn factor", got)
	}
}
