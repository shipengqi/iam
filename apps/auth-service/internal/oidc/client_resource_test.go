package oidc_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
)

func TestClientCheckRequiresExactRegisteredAndVerifiedResource(t *testing.T) {
	client := &oidc.Client{
		Status:            "active",
		GrantTypes:        []string{"client_credentials"},
		ResourceAudiences: []string{"https://api.example.com/v1"},
		VerifiedDomains:   []string{"api.example.com"},
	}
	if err := client.Check("client_credentials", "", "https://api.example.com/v1"); err != nil {
		t.Fatalf("registered exact resource rejected: %v", err)
	}
	for _, resource := range []string{
		"https://api.example.com/v2",
		"https://api.example.com/v1/",
		"https://api.example.com/v1?x=1",
		"https://api.example.com/v1#frag",
		"http://api.example.com/v1",
	} {
		if err := client.Check("client_credentials", "", resource); err == nil {
			t.Fatalf("resource %q must be rejected", resource)
		} else if oauth, ok := err.(*oidc.OAuthError); !ok || oauth.Code != "invalid_target" {
			t.Fatalf("resource %q error = %v, want invalid_target", resource, err)
		}
	}

	client.VerifiedDomains = nil
	if err := client.Check("client_credentials", "", "https://api.example.com/v1"); err == nil {
		t.Fatal("unverified host must not receive a token")
	}
}

func TestClientCheckKeepsInternalAudiences(t *testing.T) {
	client := &oidc.Client{
		Status:            "active",
		GrantTypes:        []string{"authorization_code"},
		Scopes:            []string{"openid"},
		ResourceAudiences: []string{oidc.UserinfoAudience},
	}
	if err := client.Check("authorization_code", "openid", oidc.UserinfoAudience); err != nil {
		t.Fatalf("default audience rejected: %v", err)
	}
}
