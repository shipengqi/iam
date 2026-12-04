package domain_test

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

func TestOrgMFAPolicyDefaultsAndParse(t *testing.T) {
	for _, raw := range []string{"", "{}", "null"} {
		p, err := domain.ParseOrgMFAPolicy(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if p.RequireMFA || len(p.AllowedFactors) != 2 {
			t.Fatalf("parse %q = %+v", raw, p)
		}
	}
}

func TestOrgMFAPolicyNormalizesUnknownFactors(t *testing.T) {
	p, err := domain.ParseOrgMFAPolicy(`{"require_mfa":true,"allowed_factors":["totp","sms","totp"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if !p.RequireMFA || len(p.AllowedFactors) != 1 || p.AllowedFactors[0] != domain.OrgMFAFactorTOTP {
		t.Fatalf("policy = %+v", p)
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestOrgMFAPolicyRejectsEmptyAllowedFactors(t *testing.T) {
	p := domain.OrgMFAPolicy{AllowedFactors: []string{"sms"}}
	if got := domain.IntersectAllowedFactors(p.AllowedFactors, []string{domain.OrgMFAFactorTOTP}); len(got) != 0 {
		// 交集为空不是错误值本身，调用方负责 fail-closed；这里只断言交集为空。
		t.Fatalf("intersection = %v, want empty", got)
	}
	if err := p.Validate(); err == nil {
		t.Fatal("unsupported factor must fail validation")
	}
}

func TestIntersectAllowedFactors(t *testing.T) {
	got := domain.IntersectAllowedFactors(
		[]string{domain.OrgMFAFactorWebAuthn, domain.OrgMFAFactorTOTP},
		[]string{domain.OrgMFAFactorTOTP, "sms"},
	)
	if len(got) != 1 || got[0] != domain.OrgMFAFactorTOTP {
		t.Fatalf("intersection = %v", got)
	}
	if got := domain.IntersectAllowedFactors([]string{domain.OrgMFAFactorTOTP}, []string{domain.OrgMFAFactorWebAuthn}); len(got) != 0 {
		t.Fatalf("conflict intersection = %v, want empty", got)
	}
}

func TestTenantConfigAllowedMFAMethodsValidation(t *testing.T) {
	cfg := domain.DefaultTenantConfig()
	if len(cfg.Auth.AllowedMFAMethods) != 2 {
		t.Fatalf("defaults = %v", cfg.Auth.AllowedMFAMethods)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default validate: %v", err)
	}
	cfg.Auth.AllowedMFAMethods = []string{"sms"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("unsupported method must fail validation")
	}
	cfg.Auth.AllowedMFAMethods = nil
	normalized := cfg.WithDefaults()
	if len(normalized.Auth.AllowedMFAMethods) != 2 {
		t.Fatalf("normalized = %v", normalized.Auth.AllowedMFAMethods)
	}
}
