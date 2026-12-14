package handler

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// TestWAErrorMapsCloneWarningToForbidden 守护 AUTH-25 的对外语义：
// 克隆告警是「这把 Passkey 不能用」，不是协议错误（400）也不是基础设施故障（503）。
// 归错档位会让前端把安全拒绝当成可重试的临时故障。
func TestWAErrorMapsCloneWarningToForbidden(t *testing.T) {
	cases := []struct {
		name string
		err  error
		code string
	}{
		{"clone warning", webauthn.ErrCloneWarning, response.CodeForbidden},
		{"wrapped clone warning", fmt.Errorf("finish login: %w", webauthn.ErrCloneWarning), response.CodeForbidden},
		{"ceremony session invalid", webauthn.ErrSessionInvalid, response.CodeValidation},
		{"unknown credential", webauthn.ErrCredentialUnknown, response.CodeNotFound},
		{"unexpected failure", errors.New("redis dial failed"), response.CodeStateUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			apiErr := waError(tc.err)
			if apiErr == nil {
				t.Fatal("error must not be swallowed")
			}
			if apiErr.Code != tc.code {
				t.Fatalf("code = %s, want %s", apiErr.Code, tc.code)
			}
		})
	}
}

// TestWAErrorCloneWarningKeepsCallerActionable 要求文案点明「删除这把 Passkey」，
// 因为这是用户唯一可行的恢复路径；同时不得回传底层错误细节。
func TestWAErrorCloneWarningKeepsCallerActionable(t *testing.T) {
	apiErr := waError(fmt.Errorf("validate login: %w", webauthn.ErrCloneWarning))
	if apiErr.Code != response.CodeForbidden {
		t.Fatalf("code = %s", apiErr.Code)
	}
	if !strings.Contains(apiErr.Message, "passkey") {
		t.Fatalf("message must tell the caller which credential to remove: %q", apiErr.Message)
	}
	if strings.Contains(apiErr.Message, webauthn.ErrCloneWarning.Error()) {
		t.Fatalf("internal error text leaked: %q", apiErr.Message)
	}
}
