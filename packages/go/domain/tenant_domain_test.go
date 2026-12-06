package domain_test

import (
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

func TestNormalizeAndValidateTenantDomain(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"  Corp.COM. ", "corp.com"},
		{"LOCALHOST", "localhost"},
		{"login.internal.example", "login.internal.example"},
	} {
		got := domain.NormalizeTenantDomain(tc.in)
		if got != tc.want {
			t.Fatalf("normalize(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if err := domain.ValidateTenantDomain(got); err != nil {
			t.Fatalf("validate(%q): %v", got, err)
		}
	}
	for _, raw := range []string{"", "https://corp.com", "corp.com:443", "corp..com", "-corp.com", "corp.com/path", "user@corp.com"} {
		if err := domain.ValidateTenantDomain(raw); !errors.Is(err, domain.ErrInvalidTenantDomain) {
			t.Fatalf("validate(%q) = %v, want ErrInvalidTenantDomain", raw, err)
		}
	}
}

func TestTenantDomainFromEmail(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"alice@Corp.COM", "corp.com"},
		{"alice@corp.com.", "corp.com"},
		{"alice", ""},
		{"@corp.com", ""},
		{"a@b@corp.com", ""},
		{"alice@", ""},
	} {
		if got := domain.TenantDomainFromEmail(tc.in); got != tc.want {
			t.Fatalf("TenantDomainFromEmail(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
