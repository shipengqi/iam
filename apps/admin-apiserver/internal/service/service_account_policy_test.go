package service_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
)

func TestServiceAccountAppPolicy(t *testing.T) {
	// confidential + client_secret_basic 的 client_credentials app 无需 redirect_uri。
	policy, err := service.ValidateAppPolicy(service.AppCreateInput{
		Name: "billing worker", ClientID: "billing-worker",
		ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: []string{"client_credentials"},
		Scopes:     []string{"billing.read"},
	})
	if err != nil {
		t.Fatalf("service account policy: %v", err)
	}
	if !service.IsServiceAccount(policy.GrantTypes) {
		t.Fatal("expected service account grant")
	}
	if policy.Scopes[0] != "billing.read" {
		t.Fatalf("unexpected scopes: %v", policy.Scopes)
	}

	cases := []struct {
		name string
		in   service.AppCreateInput
	}{
		{"public cannot register client_credentials", service.AppCreateInput{
			Name: "n", ClientID: "sa1", ClientType: "public", GrantTypes: []string{"client_credentials"},
		}},
		{"mixed grants rejected", service.AppCreateInput{
			Name: "n", ClientID: "sa2", ClientType: "confidential",
			GrantTypes: []string{"client_credentials", "authorization_code"},
		}},
		{"basic auth required", service.AppCreateInput{
			Name: "n", ClientID: "sa3", ClientType: "confidential", TokenEndpointAuthMethod: "none",
			GrantTypes: []string{"client_credentials"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := service.ValidateAppPolicy(tc.in); err == nil {
				t.Fatal("invalid service account policy must fail")
			}
		})
	}
}
