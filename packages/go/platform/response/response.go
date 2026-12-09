// Package response 定义全系统统一的 API 响应结构与错误码。
package response

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// Envelope 是成功响应统一格式：{ success, data, message, timestamp }。
type Envelope struct {
	Success   bool   `json:"success"`
	Data      any    `json:"data,omitempty"`
	Message   string `json:"message,omitempty"`
	Timestamp string `json:"timestamp"`
}

// ErrorEnvelope 是错误响应统一格式：{ success, error: { code, message, details } }。
type ErrorEnvelope struct {
	Success bool        `json:"success"`
	Error   ErrorDetail `json:"error"`
	// 规范中的 timestamp 字段在错误响应中也保留，便于排查。
	Timestamp string `json:"timestamp"`
}

type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// APIError 是服务层返回的结构化错误，Handler 负责映射为 HTTP 响应。
type APIError struct {
	HTTPStatus int
	Code       string
	Message    string
	Details    any
	// Cause 保存导致该错误的结构化根因（可选），仅供 errors.Is/As 使用；
	// 零值安全，不影响 Fail 通过 errors.As 解析出的 *APIError。
	Cause error `json:"-"`
}

func (e *APIError) Error() string { return e.Message }

// Unwrap 返回结构化根因，使哨兵错误可被 errors.Is 识别，同时保持错误精确类型不变。
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// 预定义错误码。命名遵循 {域}_{原因}，便于前端按 code 分支处理。
const (
	CodeValidation    = "VALIDATION_ERROR"
	CodeUnauthorized  = "UNAUTHORIZED"
	CodeNotFound      = "NOT_FOUND"
	CodeConflict      = "CONFLICT"
	CodeTenantMissing = "TENANT_CONTEXT_MISSING"
	CodeForbidden     = "FORBIDDEN"
	// CodeAccountLocked 表示认证被账号锁定拒绝：属于认证域而非权限域，
	// 与 CodeForbidden（已认证但权限不足）分开，避免前端把锁定误报为越权。
	CodeAccountLocked = "ACCOUNT_LOCKED"
	// CodeTooManyRequests 表示固定窗口内请求数超过阈值（限流）。
	CodeTooManyRequests = "TOO_MANY_REQUESTS"
	// CodeStateUnavailable 表示无法确认可信状态（如 DB 故障且缓存过期）。
	// 用于 fail-closed 拒绝：不降级、不放行。
	CodeStateUnavailable = "STATE_UNAVAILABLE"
	CodeInternal         = "INTERNAL_ERROR"
	CodeOrgHasChildren   = "ORG_HAS_CHILDREN"
	CodeOrgHasUsers      = "ORG_HAS_USERS"
	CodeOrgCycle         = "ORG_CYCLE"
	CodeOrgDepthLimit    = "ORG_DEPTH_LIMIT"
	// CodeNeedsMFA 表示密码正确但需第二因子完成认证（登录阶段挑战）。
	// 语义属认证未完成，故映射 401 而非 403。
	CodeNeedsMFA = "NEEDS_MFA"
	// CodeInvalidMFAChallenge 表示挑战令牌无效、过期、跨租户或已重放。
	// 不泄漏用户存在性；与 NEEDS_MFA 同属认证未完成。
	CodeInvalidMFAChallenge = "INVALID_MFA_CHALLENGE"
	// CodeMFANotEnrolled 表示账户被要求 MFA 但尚未绑定任何因子（fail-closed 的可诊断拒绝）。
	CodeMFANotEnrolled = "MFA_NOT_ENROLLED"
	// CodeMFAEnrollmentRequired 表示强制 MFA 且用户没有任何因子：密码已通过，
	// 但只能进入受限绑定事务，确认新因子前不签发任何完整凭据（ADR-0009）。
	CodeMFAEnrollmentRequired = "MFA_ENROLLMENT_REQUIRED"
	// CodeMFARecoveryRequired 表示本次使用了恢复码：只能进入受限恢复事务，
	// 重新绑定并确认认证器后才完成正常认证（ADR-0009）。
	CodeMFARecoveryRequired = "MFA_RECOVERY_REQUIRED"
	// CodeEmailVerificationRequired 表示密码正确但租户要求先验证邮箱。
	// 与 MFA 挑战同属「认证未完成」，映射 401，调用方按 code 分支处理。
	CodeEmailVerificationRequired = "EMAIL_VERIFICATION_REQUIRED"
	// CodeCaptchaRequired 表示本次尝试需要人机校验但请求未携带有效答案。
	// 与 NEEDS_MFA 同属认证未完成，映射 401；details.kinds 告知前端要哪种。
	CodeCaptchaRequired = "CAPTCHA_REQUIRED"
	// CodeCaptchaInvalid 表示答案错误、过期、重放或种类不符。
	CodeCaptchaInvalid = "CAPTCHA_INVALID"
	// CodeCaptchaKindDisabled 表示签发了一个租户未启用的验证码种类。
	CodeCaptchaKindDisabled = "CAPTCHA_KIND_DISABLED"
)

var errorStatus = map[string]int{
	CodeValidation:          http.StatusBadRequest,
	CodeUnauthorized:        http.StatusUnauthorized,
	CodeNotFound:            http.StatusNotFound,
	CodeConflict:            http.StatusConflict,
	CodeTenantMissing:       http.StatusBadRequest,
	CodeForbidden:           http.StatusForbidden,
	CodeAccountLocked:       http.StatusLocked,
	CodeTooManyRequests:     http.StatusTooManyRequests,
	CodeStateUnavailable:    http.StatusServiceUnavailable,
	CodeOrgHasChildren:      http.StatusConflict,
	CodeOrgHasUsers:         http.StatusConflict,
	CodeOrgCycle:            http.StatusBadRequest,
	CodeOrgDepthLimit:       http.StatusBadRequest,
	CodeNeedsMFA:            http.StatusUnauthorized,
	CodeInvalidMFAChallenge: http.StatusUnauthorized,
	CodeMFANotEnrolled:      http.StatusBadRequest,
	// 受限绑定/恢复与 NEEDS_MFA 同属「认证未完成」，因此都是 401：
	// 调用方按 code 分支处理，不会误判为权限不足（403）或服务故障（503）。
	CodeMFAEnrollmentRequired:     http.StatusUnauthorized,
	CodeMFARecoveryRequired:       http.StatusUnauthorized,
	CodeEmailVerificationRequired: http.StatusUnauthorized,
	CodeCaptchaRequired:           http.StatusUnauthorized,
	CodeCaptchaInvalid:            http.StatusBadRequest,
	CodeCaptchaKindDisabled:       http.StatusBadRequest,
}

func NewAPIError(code, message string, details any) *APIError {
	status, ok := errorStatus[code]
	if !ok {
		status = http.StatusInternalServerError
	}
	return &APIError{HTTPStatus: status, Code: code, Message: message, Details: details}
}

// Invalid 是管理面严格 JSON 校验的唯一错误形状：
// VALIDATION_ERROR + details{field, reason}。字段路径让调用方定位输入，
// reason 承载具体原因；任何 wire 契约都不得自带另一种错误结构。
func Invalid(field, reason string) *APIError {
	return NewAPIError(CodeValidation, "invalid request", map[string]string{
		"field":  field,
		"reason": reason,
	})
}

// Internal 把未知错误折叠为对外统一的 500，同时保留根因，
// 使上层仍能通过 errors.Is/As 诊断（不落日志，避免 platform 层依赖日志库）。
func Internal(err error) *APIError {
	return &APIError{
		HTTPStatus: http.StatusInternalServerError,
		Code:       CodeInternal,
		Message:    "internal server error", // 生产环境不暴露内部错误详情
		Details:    nil,
		Cause:      err,
	}
}

func now() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func OK(w http.ResponseWriter, data any) {
	WriteJSON(w, http.StatusOK, Envelope{
		Success: true, Data: data, Message: "ok", Timestamp: now(),
	})
}

func Created(w http.ResponseWriter, data any) {
	WriteJSON(w, http.StatusCreated, Envelope{
		Success: true, Data: data, Message: "created", Timestamp: now(),
	})
}

func NoContent(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }

// Fail 将错误映射为统一错误响应。
// 使用 errors.As 而非类型断言：任何被 %w 包装过的 *APIError 都保留其原始状态码，
// 避免 fail-closed 的 503 等精确语义在传输层退化为 500。
func Fail(w http.ResponseWriter, err error) {
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr == nil {
		apiErr = Internal(err)
	}
	WriteJSON(w, apiErr.HTTPStatus, ErrorEnvelope{
		Success: false,
		Error: ErrorDetail{
			Code:    apiErr.Code,
			Message: apiErr.Message,
			Details: apiErr.Details,
		},
		Timestamp: now(),
	})
}
