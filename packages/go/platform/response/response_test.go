package response_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestOKEnvelopeShape(t *testing.T) {
	w := httptest.NewRecorder()
	response.OK(w, map[string]string{"id": "t_001"})

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var got response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !got.Success || got.Message != "ok" || got.Timestamp == "" {
		t.Fatalf("unexpected envelope: %+v", got)
	}
	if got.Data == nil {
		t.Fatal("data missing")
	}
}

func TestCreatedStatus(t *testing.T) {
	w := httptest.NewRecorder()
	response.Created(w, "x")
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201", w.Code)
	}
}

func TestFailKnownAPIError(t *testing.T) {
	w := httptest.NewRecorder()
	response.Fail(w, response.NewAPIError(response.CodeNotFound, "tenant not found", nil))

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	var got response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Success || got.Error.Code != response.CodeNotFound || got.Error.Message == "" {
		t.Fatalf("unexpected error envelope: %+v", got)
	}
	if got.Timestamp == "" {
		t.Fatal("timestamp missing")
	}
}

func TestFailUnknownErrorHidesDetails(t *testing.T) {
	w := httptest.NewRecorder()
	response.Fail(w, errors.New("db password is secret"))

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	var got response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got.Error.Code != response.CodeInternal {
		t.Fatalf("code = %q, want INTERNAL_ERROR", got.Error.Code)
	}
	if got.Error.Message != "internal server error" || got.Error.Details != nil {
		t.Fatalf("internal details leaked: %+v", got.Error)
	}
}

// TestFailWrappedAPIErrorKeepsStatus 守护 errors.As 语义：
// 被 %w 包装的 *APIError 必须保留原始状态码（503 不得退化为 500）。
func TestFailWrappedAPIErrorKeepsStatus(t *testing.T) {
	base := response.NewAPIError(response.CodeStateUnavailable, "state unavailable", nil)

	cases := []struct {
		name string
		err  error
	}{
		{"direct", base},
		{"fmt_errorf_wrap", fmt.Errorf("x: %w", base)},
		{"nested_wrap", fmt.Errorf("oidc exchange: %w", fmt.Errorf("x: %w", base))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			response.Fail(w, tc.err)

			if w.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d, want 503", w.Code)
			}
			var got response.ErrorEnvelope
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got.Error.Code != response.CodeStateUnavailable {
				t.Fatalf("code = %q, want %q", got.Error.Code, response.CodeStateUnavailable)
			}
		})
	}
}

// TestFailUnknownErrorPreservesCause 守护未知错误折叠为 500 时根因不丢失：
// Internal 产出的 *APIError 必须能被 errors.Is/As 还原到原始错误。
func TestFailUnknownErrorPreservesCause(t *testing.T) {
	orig := errors.New("db password is secret")
	apiErr := response.Internal(orig)

	if apiErr.HTTPStatus != http.StatusInternalServerError || apiErr.Code != response.CodeInternal {
		t.Fatalf("unexpected internal error: %+v", apiErr)
	}
	if !errors.Is(apiErr, orig) {
		t.Fatal("errors.Is(apiErr, orig) = false, cause lost")
	}

	var target *sentinelError
	wrapped := response.Internal(fmt.Errorf("boot: %w", &sentinelError{}))
	if !errors.As(wrapped, &target) {
		t.Fatal("errors.As cannot recover typed cause from Internal")
	}

	w := httptest.NewRecorder()
	response.Fail(w, orig)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	var got response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if got.Error.Code != response.CodeInternal || got.Error.Message != "internal server error" {
		t.Fatalf("internal details leaked: %+v", got.Error)
	}
}

type sentinelError struct{}

func (*sentinelError) Error() string { return "sentinel" }

func TestNoContent(t *testing.T) {
	w := httptest.NewRecorder()
	response.NoContent(w)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", w.Code)
	}
	if w.Body.Len() != 0 {
		t.Fatalf("expected empty body, got %q", w.Body.String())
	}
}

// TestNeedsMFAErrorCodes 守护 NEEDS_MFA / INVALID_MFA_CHALLENGE 的 401 语义
// 与 MFA_NOT_ENROLLED 的可诊断 400 语义，并验证 details 原样进入错误 Envelope。
func TestNeedsMFAErrorCodes(t *testing.T) {
	cases := []struct {
		code   string
		status int
	}{
		{response.CodeNeedsMFA, http.StatusUnauthorized},
		{response.CodeInvalidMFAChallenge, http.StatusUnauthorized},
		{response.CodeMFANotEnrolled, http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			api := response.NewAPIError(tc.code, tc.code, map[string]any{"mfa_token": "tk", "expires_in": 300})
			if api.HTTPStatus != tc.status {
				t.Fatalf("HTTPStatus = %d, want %d", api.HTTPStatus, tc.status)
			}
			w := httptest.NewRecorder()
			response.Fail(w, api)
			if w.Code != tc.status {
				t.Fatalf("response status = %d, want %d", w.Code, tc.status)
			}
			var got response.ErrorEnvelope
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got.Error.Code != tc.code || got.Error.Details == nil {
				t.Fatalf("error envelope = %+v", got.Error)
			}
		})
	}
}
