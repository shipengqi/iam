package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type fakeVerifiedDomains struct {
	hosts map[string]bool
	err   error
}

func (f fakeVerifiedDomains) HasUsableHost(_ context.Context, _, host string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	return f.hosts[host], nil
}

func appInput(audiences []string) service.AppCreateInput {
	return service.AppCreateInput{
		Name: "orders api", ClientID: "orders-api",
		ClientType:              "confidential",
		TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes:              []string{"client_credentials"},
		Scopes:                  []string{"orders:read"},
		ResourceAudiences:       audiences,
	}
}

func apiErrorCode(t *testing.T, err error) string {
	t.Helper()
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error %v is not an APIError", err)
	}
	return apiErr.Code
}

// TestAppResourceAudienceRequiresVerifiedHost 业务 audience 只能落在已验证域名下；
// 同一域名下的不同 path 都允许，默认 iam-userinfo 不受影响。
func TestAppResourceAudienceRequiresVerifiedHost(t *testing.T) {
	domains := fakeVerifiedDomains{hosts: map[string]bool{"api.example.com": true}}
	if _, err := service.ValidateAppPolicy(appInput([]string{"iam-userinfo"})); err != nil {
		t.Fatalf("default audience rejected: %v", err)
	}
	policy, err := service.ValidateAppPolicy(appInput([]string{
		"https://api.example.com/v1", "https://api.example.com/v2",
	}), domains)
	if err != nil || len(policy.ResourceAudiences) != 2 {
		t.Fatalf("verified host with paths = %+v / %v", policy.ResourceAudiences, err)
	}
	if _, err := service.ValidateAppPolicy(appInput([]string{"https://api.example.com"}), fakeVerifiedDomains{}); err == nil {
		t.Fatal("unverified host must be rejected")
	}
}

func TestAppResourceAudienceRejectsUnsafeAndReserved(t *testing.T) {
	domains := fakeVerifiedDomains{hosts: map[string]bool{"api.example.com": true}}
	for _, tc := range []struct {
		resource string
		wantCode string
	}{
		{"iam-admin", response.CodeForbidden},
		{"https://api.example.com/v1?x=1", response.CodeValidation},
		{"https://api.example.com/v1#frag", response.CodeValidation},
		{"http://api.example.com/v1", response.CodeValidation},
		{"api.example.com/v1", response.CodeValidation},
		{"https://127.0.0.1/v1", response.CodeValidation},
	} {
		_, err := service.ValidateAppPolicy(appInput([]string{tc.resource}), domains)
		if err == nil || apiErrorCode(t, err) != tc.wantCode {
			t.Fatalf("resource %q error = %v, want code %s", tc.resource, err, tc.wantCode)
		}
	}
}

func TestAppResourceAudienceStateUnavailableFailsClosed(t *testing.T) {
	domains := fakeVerifiedDomains{err: errors.New("db down")}
	_, err := service.ValidateAppPolicy(appInput([]string{"https://api.example.com/v1"}), domains)
	if err == nil || apiErrorCode(t, err) != response.CodeStateUnavailable {
		t.Fatalf("verification lookup failure must fail closed: %v", err)
	}
}
