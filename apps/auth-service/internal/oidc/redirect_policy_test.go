package oidc_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/domain/oidcpolicy"
)

// Execution checks the same policy module used by admin registration, then
// applies exact set membership against the registered URIs.
func TestAllowsRedirectExactSetMembership(t *testing.T) {
	cases := []struct {
		name       string
		registered []string
		uri        string
		want       bool
	}{
		{"registered https", []string{"https://rp.example.com/cb"}, "https://rp.example.com/cb", true},
		{"query is part of identity", []string{"https://rp.example.com/cb?a=1"}, "https://rp.example.com/cb", false},
		{"unregistered https", []string{"https://rp.example.com/cb"}, "https://rp.example.com/other", false},
		{"registered loopback", []string{"http://localhost:8080/cb"}, "http://localhost:8080/cb", true},
		{"registered plain http rejected", []string{"http://rp.example.com/cb"}, "http://rp.example.com/cb", false},
		{"registered wildcard rejected", []string{"https://rp.example.com/*"}, "https://rp.example.com/*", false},
		{"registered fragment rejected", []string{"https://rp.example.com/cb#f"}, "https://rp.example.com/cb#f", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &oidc.Client{RedirectURIs: tc.registered}
			if got := c.AllowsRedirect(tc.uri); got != tc.want {
				t.Fatalf("AllowsRedirect(%q) = %v, want %v", tc.uri, got, tc.want)
			}
			// The syntax half of the predicate is the shared module's decision.
			if registered := containsAll(tc.registered, tc.uri); registered &&
				oidcpolicy.ValidRedirect(oidcpolicy.Redirect, tc.uri) != tc.want {
				t.Fatalf("policy and registration disagree for %q", tc.uri)
			}
		})
	}
}

func containsAll(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}
