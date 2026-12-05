package domain_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

type stubLeakChecker struct {
	leaked bool
	err    error
	calls  int
}

func (s *stubLeakChecker) Check(context.Context, string) (bool, error) {
	s.calls++
	return s.leaked, s.err
}

func TestValidatePasswordStrongPasses(t *testing.T) {
	if err := domain.ValidatePassword("Str0ng!Pass", domain.DefaultTenantConfig().Password); err != nil {
		t.Fatalf("strong password rejected: %v", err)
	}
}

func TestDefaultPolicyUsesLengthInsteadOfComplexity(t *testing.T) {
	// NIST SP 800-63B：默认不要求字符类别组合，长口令短语应直接通过。
	if err := domain.ValidatePassword("correct-horse-battery-staple", domain.DefaultTenantConfig().Password); err != nil {
		t.Fatalf("long passphrase rejected by default policy: %v", err)
	}
	p := domain.DefaultTenantConfig().Password
	if p.RequireUpper || p.RequireLower || p.RequireDigit || p.RequireSymbol {
		t.Fatalf("complexity requirements must be off by default: %+v", p)
	}
}

func TestValidatePasswordUsesDefaultForZeroPolicy(t *testing.T) {
	// 零值策略必须回退到安全基线，而不是放行一切。
	if err := domain.ValidatePassword("weak", domain.PasswordPolicy{}); err == nil {
		t.Fatal("zero policy must fall back to secure defaults")
	}
}

func TestValidatePasswordLength(t *testing.T) {
	err := domain.ValidatePassword("Ab1!", domain.DefaultTenantConfig().Password)
	var ve *domain.PasswordValidationError
	if !errors.As(err, &ve) || ve.Reason != domain.PasswordInvalidLength {
		t.Fatalf("expected invalid length, got %v", err)
	}
}

func TestValidatePasswordMissingComplexity(t *testing.T) {
	p := domain.DefaultTenantConfig().Password
	p.RequireUpper = true
	err := domain.ValidatePassword("alllowercase1!", p)
	var ve *domain.PasswordValidationError
	if !errors.As(err, &ve) || ve.Reason != domain.PasswordMissingComplexity {
		t.Fatalf("expected missing complexity, got %v", err)
	}
	if len(ve.Missing) == 0 {
		t.Fatal("missing details must be populated for adapter mapping")
	}
}

func TestValidatePasswordLeakedDictionary(t *testing.T) {
	p := domain.DefaultTenantConfig().Password
	p.MinLength = 1 // 绕开长度与复杂度校验，专测字典命中
	p.RequireUpper, p.RequireLower, p.RequireSymbol = false, false, false
	err := domain.ValidatePassword("123456", p)
	var ve *domain.PasswordValidationError
	if !errors.As(err, &ve) || ve.Reason != domain.PasswordLeaked {
		t.Fatalf("expected leaked, got %v", err)
	}
	// 关闭检测后应通过（仍满足复杂度则另设策略）。
	p.CheckLeaked = false
	if err := domain.ValidatePassword("Xy9#unique-passphrase", p); err != nil {
		t.Fatalf("unique password should pass: %v", err)
	}
}

func TestValidatePasswordLeakCheckUnavailableIsNotSilent(t *testing.T) {
	p := domain.DefaultTenantConfig().Password
	checker := &stubLeakChecker{err: errors.New("network down")}
	err := domain.ValidatePasswordWithChecker(context.Background(), "correct-horse-battery-staple", p, checker)
	var ve *domain.PasswordValidationError
	if !errors.As(err, &ve) || ve.Reason != domain.PasswordLeakUnavailable {
		t.Fatalf("expected leak-check unavailability, got %v", err)
	}
	if checker.calls != 1 {
		t.Fatalf("checker calls = %d, want 1", checker.calls)
	}
}

func TestValidatePasswordUsesInjectedChecker(t *testing.T) {
	p := domain.DefaultTenantConfig().Password
	checker := &stubLeakChecker{leaked: true}
	err := domain.ValidatePasswordWithChecker(context.Background(), "correct-horse-battery-staple", p, checker)
	var ve *domain.PasswordValidationError
	if !errors.As(err, &ve) || ve.Reason != domain.PasswordLeaked {
		t.Fatalf("expected injected leaked result, got %v", err)
	}
}

func TestValidatePasswordCountsRunesNotBytes(t *testing.T) {
	// 中文按 rune 计数，6 个汉字满足 MinLength=6。
	p := domain.DefaultTenantConfig().Password
	p.MinLength, p.MaxLength = 6, 12
	p.RequireUpper, p.RequireLower, p.RequireDigit, p.RequireSymbol = false, false, false, false
	p.CheckLeaked = false
	if err := domain.ValidatePassword("密码密码密码密码", p); err != nil {
		t.Fatalf("6 runes should pass, got %v", err)
	}
}
