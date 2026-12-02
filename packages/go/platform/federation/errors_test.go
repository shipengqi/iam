package federation

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestAPIErrorIsOneVocabulary(t *testing.T) {
	cases := []struct {
		name   string
		err    error
		status int
	}{
		{"mapping denied", ErrMappingDenied, http.StatusForbidden},
		{"account not active", ErrAccountNotActive, http.StatusNotFound},
		{"invalid subject", ErrSubjectInvalid, http.StatusBadRequest},
		{"invalid source", ErrSourceInvalid, http.StatusBadRequest},
		{"link conflict", ErrLinkConflict, http.StatusConflict},
		{"email in use", ErrEmailInUse, http.StatusConflict},
		{"wrapped sentinel", fmt.Errorf("bind: %w", ErrLinkConflict), http.StatusConflict},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := APIError(tc.err)
			if got == nil || got.HTTPStatus != tc.status {
				t.Fatalf("mapped = %+v, want status %d", got, tc.status)
			}
		})
	}

	// 非本域错误不在这里兜底，交给调用方给出各自的 fail-closed 文案。
	if got := APIError(errors.New("storage unavailable")); got != nil {
		t.Fatalf("unknown error mapped unexpectedly: %+v", got)
	}
	upstream := response.NewAPIError(response.CodeForbidden, "cross region", nil)
	if got := APIError(fmt.Errorf("admission: %w", upstream)); got == nil || got.HTTPStatus != http.StatusForbidden {
		t.Fatalf("upstream APIError not preserved: %+v", got)
	}
}
