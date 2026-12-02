// Package authoritative 是「权威状态不可用」fail-closed 错误的唯一 owner。
//
// ADR-0005：无法确认凭据代际等权威状态时返回 503，不把状态缺失当作未撤销。
// credentialstate 与 credentialrevocation 都通过本包构造错误，不再各自拼装
// *response.APIError；业务结果（账号不存在、代际不匹配）不得走这里。
package authoritative

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// ErrUnavailable 是权威状态不可用的唯一哨兵，供 errors.Is 与测试断言。
// 对外错误仍是精确的 *response.APIError，哨兵只存在于 Cause 链中。
var ErrUnavailable = errors.New("authoritative state unavailable")

// Scope 是错误归属的最小描述；Domain 标明调用方所属权威域。
type Scope struct {
	Domain   string
	TenantID string
	UserID   string
	Reason   string
	Target   string
}

// Unavailable 构造唯一的 fail-closed 503：精确 *response.APIError(503,
// STATE_UNAVAILABLE)，Cause 包裹 ErrUnavailable、step 与原始 cause，
// 因此 errors.Is(err, ErrUnavailable) 和 errors.Is(err, cause) 都成立。
func Unavailable(scope Scope, step string, cause error) *response.APIError {
	causeText := ""
	if cause != nil {
		causeText = cause.Error()
	}
	var wrapped error
	if cause == nil {
		wrapped = fmt.Errorf("%w: domain=%s step=%s", ErrUnavailable, scope.Domain, step)
	} else {
		wrapped = fmt.Errorf("%w: domain=%s step=%s: %w", ErrUnavailable, scope.Domain, step, cause)
	}
	return &response.APIError{
		HTTPStatus: http.StatusServiceUnavailable,
		Code:       response.CodeStateUnavailable,
		Message:    "authoritative state unavailable",
		Details: map[string]any{
			"domain":    scope.Domain,
			"step":      step,
			"reason":    scope.Reason,
			"tenant_id": scope.TenantID,
			"user_id":   scope.UserID,
			"target":    scope.Target,
			"cause":     causeText,
		},
		Cause: wrapped,
	}
}
