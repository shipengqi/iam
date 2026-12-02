package service_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
)

func appSvc() *service.AppService {
	return service.NewAppService(nil)
}

func TestE1AppPolicyValidation(t *testing.T) {
	svc := appSvc()
	cases := []struct {
		name string
		in   service.AppCreateInput
	}{
		{"missing redirect", service.AppCreateInput{Name: "n", ClientID: "c1", ClientType: "public", GrantTypes: []string{"authorization_code"}}},
		{"wildcard redirect", service.AppCreateInput{Name: "n", ClientID: "c2", ClientType: "public", RedirectURIs: []string{"https://example.test/*"}, GrantTypes: []string{"authorization_code"}}},
		{"plain http redirect", service.AppCreateInput{Name: "n", ClientID: "c3", ClientType: "public", RedirectURIs: []string{"http://example.test/cb"}, GrantTypes: []string{"authorization_code"}}},
		{"unregistered grant", service.AppCreateInput{Name: "n", ClientID: "c4", ClientType: "public", RedirectURIs: []string{"https://example.test/cb"}, GrantTypes: []string{"client_credentials"}}},
		{"admin audience", service.AppCreateInput{Name: "n", ClientID: "c5", ClientType: "public", RedirectURIs: []string{"https://example.test/cb"}, GrantTypes: []string{"authorization_code"}, ResourceAudiences: []string{"iam-admin"}}},
		{"admin scope", service.AppCreateInput{Name: "n", ClientID: "c6", ClientType: "public", RedirectURIs: []string{"https://example.test/cb"}, GrantTypes: []string{"authorization_code"}, Scopes: []string{"admin"}}},
		{"confidential without secret method", service.AppCreateInput{Name: "n", ClientID: "c7", ClientType: "confidential", RedirectURIs: []string{"https://example.test/cb"}, GrantTypes: []string{"authorization_code"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := svc.Create(nil, tc.in); err == nil {
				t.Fatal("invalid app registration must fail")
			}
		})
	}
}

func TestE1AppDefaultPolicy(t *testing.T) {
	policy, err := service.ValidateAppPolicy(service.AppCreateInput{
		Name: "n", ClientID: "public-rp", ClientType: "public",
		RedirectURIs: []string{"https://example.test/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if policy.TokenEndpointAuthMethod != "none" || policy.SecretHash != "" {
		t.Fatalf("public client must not receive a secret: %+v", policy)
	}
	if len(policy.GrantTypes) != 2 || policy.GrantTypes[0] != "authorization_code" || policy.GrantTypes[1] != "refresh_token" {
		t.Fatalf("unexpected grants: %v", policy.GrantTypes)
	}
	if len(policy.Scopes) == 0 || len(policy.ResourceAudiences) != 1 || policy.ResourceAudiences[0] != "iam-userinfo" {
		t.Fatalf("unexpected scope/resource defaults: %+v", policy)
	}
}
