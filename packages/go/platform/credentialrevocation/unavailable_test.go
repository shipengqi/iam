package credentialrevocation

import (
	"errors"
	"net/http"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/authoritative"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// UnavailableError 保留本包名，但必须与 credentialstate 共用同一个 seam。
func TestUnavailableErrorDelegatesToSharedSeam(t *testing.T) {
	dbDown := errors.New("redis down")
	scope := Scope{TenantID: "t1", UserID: "u1", Reason: ReasonLogout, Target: TargetAccount}
	cases := []struct {
		name      string
		step      string
		cause     error
		wantCause string
	}{
		{"validate without cause", "validate", nil, ""},
		{"critical write with cause", StepRevokeUser, dbDown, dbDown.Error()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := UnavailableError(scope, tc.step, tc.cause)
			api, ok := err.(*response.APIError)
			if !ok {
				t.Fatalf("error must be exact *response.APIError, got %T", err)
			}
			if api.HTTPStatus != http.StatusServiceUnavailable || api.Code != response.CodeStateUnavailable {
				t.Fatalf("want 503/%s, got %d/%s", response.CodeStateUnavailable, api.HTTPStatus, api.Code)
			}
			details, ok := api.Details.(map[string]any)
			if !ok {
				t.Fatalf("details = %T, want map[string]any", api.Details)
			}
			for key, want := range map[string]any{
				"domain": "credential_revocation", "step": tc.step, "reason": string(ReasonLogout),
				"tenant_id": "t1", "user_id": "u1", "target": string(TargetAccount), "cause": tc.wantCause,
			} {
				if details[key] != want {
					t.Fatalf("details[%q] = %v, want %v", key, details[key], want)
				}
			}
			// 哨兵只有一个 owner；两个包暴露的名字是同一个 error 对象。
			if ErrUnavailable != authoritative.ErrUnavailable {
				t.Fatal("ErrUnavailable must be the shared sentinel")
			}
			if !errors.Is(err, ErrUnavailable) || !errors.Is(err, authoritative.ErrUnavailable) {
				t.Fatalf("error must wrap shared ErrUnavailable: %v", err)
			}
			if tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("error must wrap original cause: %v", err)
			}
		})
	}
}
