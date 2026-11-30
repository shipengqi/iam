package tenantadmission

import (
	"errors"
	"net/http"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 拒绝原因哨兵。拒绝错误本身是精确 *response.APIError，原因通过 Code 与
// Details.reason 编码；判定使用下面的 Is* 函数，不直接比较字符串。
var (
	ErrRegionMismatch   = errors.New("tenant region mismatch")
	ErrStateUnavailable = errors.New("tenant state unavailable")
	ErrTenantRequired   = errors.New("tenant is required")
	// ErrTenantNotFound 与 ConfigSource.ErrNotFound 是同一事实：租户不存在。
	ErrTenantNotFound = ErrNotFound
	ErrTenantDeleted  = errors.New("tenant deleted")
	ErrTenantDisabled = errors.New("tenant is disabled")
)

// 对外稳定的机器码。HTTP body 的 error.code 与 gRPC error_code 同源，
// 避免 admin/SDK/调用方各自理解租户生命周期。
const (
	CodeStateUnavailable     = response.CodeStateUnavailable
	CodeTenantRegionMismatch = "TENANT_REGION_MISMATCH"
	CodeTenantDisabled       = "TENANT_DISABLED"
	CodeTenantDeleted        = "TENANT_DELETED"
	CodeTenantNotFound       = "TENANT_NOT_FOUND"
)

// newDenial 构造精确类型 *response.APIError —— 关键约束：
// response.Fail 用类型断言 err.(*APIError) 而非 errors.As，
// 因此拒绝错误必须是精确的 *APIError，才能被 HTTP Handler 正确映射。
func newDenial(kind error, code, message string, status int) error {
	return &response.APIError{
		HTTPStatus: status,
		Code:       code,
		Message:    message,
		Details:    map[string]any{"reason": kind.Error()},
		Cause:      kind,
	}
}

// RegionDenial 构造跨地域拒绝错误（403 FORBIDDEN，reason 区分 lifecycle 拒绝）。
func RegionDenial() error {
	return newDenial(ErrRegionMismatch, response.CodeForbidden, "tenant region mismatch", http.StatusForbidden)
}

// UnavailableDenial 构造状态不可用拒绝错误（503 STATE_UNAVAILABLE）。
func UnavailableDenial() error {
	return newDenial(ErrStateUnavailable, CodeStateUnavailable, "tenant state unavailable", http.StatusServiceUnavailable)
}

// TenantRequiredDenial 构造缺少租户上下文的拒绝错误（400 VALIDATION_ERROR）。
func TenantRequiredDenial() error {
	return newDenial(ErrTenantRequired, response.CodeValidation, "tenant is required", http.StatusBadRequest)
}

// TenantNotFoundDenial 构造租户不存在的拒绝（404）。不存在租户不能退回默认配置。
func TenantNotFoundDenial() error {
	return newDenial(ErrTenantNotFound, CodeTenantNotFound, "tenant not found", http.StatusNotFound)
}

// TenantDeletedDenial 构造软删除租户的拒绝（404）。它与「从未存在」保持独立机器码。
func TenantDeletedDenial() error {
	return newDenial(ErrTenantDeleted, CodeTenantDeleted, "tenant is deleted", http.StatusNotFound)
}

// TenantDisabledDenial 构造存在但不允许认证的租户拒绝（403）。status 只作为
// details 展示，不改变 reason，保证机器码与判定稳定。
func TenantDisabledDenial(status string) error {
	denial := newDenial(ErrTenantDisabled, CodeTenantDisabled, "tenant is disabled", http.StatusForbidden)
	if status != "" {
		if apiErr, ok := denial.(*response.APIError); ok {
			if details, ok := apiErr.Details.(map[string]any); ok {
				details["status"] = status
			}
		}
	}
	return denial
}

// IsRegionDenied 判定是否为地域拒绝。不能只按 403 判断：生命周期拒绝也是 403。
func IsRegionDenied(err error) bool {
	return errors.Is(err, ErrRegionMismatch)
}

// IsUnavailable 判定是否为状态不可用拒绝。
func IsUnavailable(err error) bool {
	e, ok := err.(*response.APIError)
	return ok && e.Code == CodeStateUnavailable
}

// IsTenantRequired 判定是否为缺少租户上下文的拒绝。
func IsTenantRequired(err error) bool {
	e, ok := err.(*response.APIError)
	return ok && e.Code == response.CodeValidation && errors.Is(err, ErrTenantRequired)
}

// IsTenantNotFound 判定租户不存在的拒绝。
func IsTenantNotFound(err error) bool {
	e, ok := err.(*response.APIError)
	return ok && e.Code == CodeTenantNotFound && errors.Is(err, ErrTenantNotFound)
}

// IsTenantDeleted 判定软删除租户的拒绝。
func IsTenantDeleted(err error) bool {
	e, ok := err.(*response.APIError)
	return ok && e.Code == CodeTenantDeleted && errors.Is(err, ErrTenantDeleted)
}

// IsTenantDisabled 判定存在但被停用/暂停的租户拒绝。
func IsTenantDisabled(err error) bool {
	e, ok := err.(*response.APIError)
	return ok && e.Code == CodeTenantDisabled && errors.Is(err, ErrTenantDisabled)
}

// IsTenantLifecycleDenied 覆盖不存在、删除与停用，供错误分类调用方使用。
func IsTenantLifecycleDenied(err error) bool {
	return IsTenantNotFound(err) || IsTenantDeleted(err) || IsTenantDisabled(err)
}

// GRPCCodeFor 把准入错误映射为 ValidateTokenResponse.error_code。
// gRPC 入口只调用此函数，不再自行理解地域/状态语义。
// default 分支同样拒绝（fail-closed）：未知错误也不放行。
func GRPCCodeFor(err error) string {
	switch {
	case IsRegionDenied(err):
		return CodeTenantRegionMismatch
	case IsTenantDisabled(err):
		return CodeTenantDisabled
	case IsTenantDeleted(err):
		return CodeTenantDeleted
	case IsTenantNotFound(err):
		return CodeTenantNotFound
	case IsUnavailable(err):
		return CodeStateUnavailable
	default:
		return CodeStateUnavailable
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
