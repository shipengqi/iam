package authoritative_test

import (
	"errors"
	"net/http"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/authoritative"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestUnavailableIsTheOnlyFailClosedConstructor(t *testing.T) {
	dbDown := errors.New("db connection refused")
	scope := authoritative.Scope{
		Domain: "credential_state", TenantID: "t1", UserID: "u1",
		Reason: "password_changed", Target: "account",
	}
	cases := []struct {
		name      string
		step      string
		cause     error
		wantCause string
	}{
		{name: "validate without cause", step: "validate", wantCause: ""},
		{name: "query tenant with cause", step: "query_tenant", cause: dbDown, wantCause: dbDown.Error()},
		{name: "critical write with cause", step: "bump_credential_version", cause: dbDown, wantCause: dbDown.Error()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var err error = authoritative.Unavailable(scope, tc.step, tc.cause)
			// 精确类型：response.Fail 的 errors.As 必须直接拿到 *APIError。
			api, ok := err.(*response.APIError)
			if !ok {
				t.Fatalf("error must be exact *response.APIError, got %T", err)
			}
			if api.HTTPStatus != http.StatusServiceUnavailable || api.Code != response.CodeStateUnavailable {
				t.Fatalf("want 503/%s, got %d/%s", response.CodeStateUnavailable, api.HTTPStatus, api.Code)
			}
			if api.Message != "authoritative state unavailable" {
				t.Fatalf("message = %q", api.Message)
			}
			details, ok := api.Details.(map[string]any)
			if !ok {
				t.Fatalf("details = %T, want map[string]any", api.Details)
			}
			for key, want := range map[string]any{
				"domain": "credential_state", "step": tc.step, "reason": "password_changed",
				"tenant_id": "t1", "user_id": "u1", "target": "account", "cause": tc.wantCause,
			} {
				if details[key] != want {
					t.Fatalf("details[%q] = %v, want %v", key, details[key], want)
				}
			}
			if !errors.Is(err, authoritative.ErrUnavailable) {
				t.Fatalf("error must wrap ErrUnavailable: %v", err)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("error must wrap original cause: %v", err)
			}
		})
	}
}
