package tenantadmission

import (
	"errors"
	"net/http"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 两个不可降级的拒绝原因（哨兵，供语义标注与测试断言）。
// 拒绝错误本身是精确 *response.APIError，原因通过 Code 与 Details.reason 编码；
// 判定请使用 IsRegionDenied / IsUnavailable。
var (
	ErrRegionMismatch   = errors.New("tenant region mismatch")
	ErrStateUnavailable = errors.New("tenant state unavailable")
	ErrTenantRequired   = errors.New("tenant is required")
)

// CodeStateUnavailable 与 response 包共享同一错误码，避免两处字符串漂移。
const CodeStateUnavailable = response.CodeStateUnavailable

// newDenial 构造精确类型 *response.APIError —— 关键约束：
// response.Fail 用类型断言 err.(*APIError) 而非 errors.As，
// 因此拒绝错误必须是精确的 *APIError，才能被 HTTP Handler 正确映射。
func newDenial(kind error, code, message string, status int) error {
	return &response.APIError{
		HTTPStatus: status,
		Code:       code,
		Message:    message,
		Details:    map[string]any{"reason": kind.Error()},
	}
}

// RegionDenial 构造跨地域拒绝错误（403 FORBIDDEN）。
func RegionDenial() error {
	return newDenial(ErrRegionMismatch, response.CodeForbidden, "tenant region mismatch", http.StatusForbidden)
}

// UnavailableDenial 构造状态不可用拒绝错误（503 STATE_UNAVAILABLE）。
func UnavailableDenial() error {
	return newDenial(ErrStateUnavailable, CodeStateUnavailable, "tenant state unavailable", http.StatusServiceUnavailable)
}

// TenantRequiredDenial 构造缺少租户上下文的拒绝错误（400 VALIDATION_ERROR）。
// 无租户时无法做地域判定，静默放行默认配置是一条 fail-open 路径，必须拒绝。
func TenantRequiredDenial() error {
	return newDenial(ErrTenantRequired, response.CodeValidation, "tenant is required", http.StatusBadRequest)
}

// IsRegionDenied 判定是否为地域拒绝。
func IsRegionDenied(err error) bool {
	e, ok := err.(*response.APIError)
	return ok && e.Code == response.CodeForbidden
}

// IsUnavailable 判定是否为状态不可用拒绝。
func IsUnavailable(err error) bool {
	e, ok := err.(*response.APIError)
	return ok && e.Code == CodeStateUnavailable
}

// IsTenantRequired 判定是否为缺少租户上下文的拒绝。
func IsTenantRequired(err error) bool {
	e, ok := err.(*response.APIError)
	return ok && e.Code == response.CodeValidation
}

// GRPCCodeFor 把准入错误映射为 ValidateTokenResponse.error_code。
// gRPC 入口只调用此函数，不再自行理解地域/状态语义。
// default 分支同样拒绝（fail-closed）：未知错误也不放行。
func GRPCCodeFor(err error, constRegionMismatch, constUnavailable string) string {
	switch {
	case IsRegionDenied(err):
		return constRegionMismatch
	case IsUnavailable(err):
		return constUnavailable
	default:
		return constUnavailable
	}
}

// HTTPStatusFor 供需要在 handler 内手动映射的场景（正常路径由 response.Fail 完成）。
// 非 *APIError 一律按 503 处理，保持 fail-closed。
func HTTPStatusFor(err error) int {
	e, ok := err.(*response.APIError)
	if !ok {
		return http.StatusServiceUnavailable
	}
	return e.HTTPStatus
}
