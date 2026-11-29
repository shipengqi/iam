// Package credentialrevocation 把「主体已作废」的范围、顺序、失败策略与跨服务投递
// 收进一个深模块。调用方只构造 Scope 并写一行 Revoke，不表达顺序、范围展开或重试细节。
package credentialrevocation

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// DefaultRevocationTTL 与 oidc.DefaultRevocationTTL 对齐；撤销标记的保留时间。
const DefaultRevocationTTL = time.Hour

// Reason 只用于审计/日志/测试断言，不影响撤销语义——调用方不传「怎么撤销」。
type Reason string

const (
	ReasonPasswordChanged Reason = "password_changed"
	ReasonPasswordReset   Reason = "password_reset"
	ReasonDisabled        Reason = "disabled"
	ReasonDeleted         Reason = "deleted"
	ReasonLogout          Reason = "logout"
	ReasonRefreshReplay   Reason = "refresh_replay"
)

// Scope 是调用方唯一需要构造的输入。
// UserID 非空时 user 级标记是关键步骤；UserID 为空时 JTI 成为关键步骤（RFC7009 单 token 撤销）。
type Scope struct {
	TenantID  string
	UserID    string
	SessionID string // 可选：精确撤销某 SSO Session
	JTI       string // 可选：精确撤销某 access token
	Reason    Reason
}

// SubjectRevocation 是唯一外部 seam。契约：
//  1. 调用方只做 `if err := rev.Revoke(ctx, scope); err != nil { return err }`：
//     禁止 `_ =`，禁止 slog.Warn 后继续，禁止自行编排顺序。
//  2. err == nil 表示安全不变量已建立；非关键清理步骤失败由 Reporter 内部记录。
//  3. err != nil 一律是精确 *response.APIError{503, STATE_UNAVAILABLE}，
//     可被 response.Fail 直接映射；未知错误也映射为 503（fail-closed）。
//  4. Revoke 幂等：同一 Scope 重复调用结果相同，副作用可重复执行。
type SubjectRevocation interface {
	Revoke(ctx context.Context, scope Scope) error
}

var (
	// ErrUnavailable 是哨兵，供 errors.Is 与测试断言；对外错误仍是精确 *APIError。
	ErrUnavailable = errors.New("credential revocation unavailable")
	// ErrInvalidScope 表示调用方传入的 Scope 不足以建立任何撤销不变量。
	ErrInvalidScope = errors.New("credential revocation: invalid scope")
)

// UnavailableError 构造精确类型错误（response.Fail 只认 *APIError）。
// Cause 字段使 errors.Is(err, ErrUnavailable) 成立，不改变精确类型。
func UnavailableError(scope Scope, step string, cause error) error {
	causeText := ""
	if cause != nil {
		causeText = cause.Error()
	}
	return &response.APIError{
		HTTPStatus: http.StatusServiceUnavailable,
		Code:       response.CodeStateUnavailable,
		Message:    "credential revocation unavailable",
		Details: map[string]any{
			"step":      step,
			"reason":    string(scope.Reason),
			"tenant_id": scope.TenantID,
			"user_id":   scope.UserID,
			"cause":     causeText,
		},
		Cause: fmt.Errorf("%w: step=%s: %v", ErrUnavailable, step, cause),
	}
}

// New 构造作废服务。sink 为 nil 时关键步骤 fail-closed；reporter 为 nil 时使用
// 结构化日志 reporter；ttl<=0 时使用 DefaultRevocationTTL。
func New(sink Sink, reporter Reporter, ttl time.Duration) SubjectRevocation {
	if ttl <= 0 {
		ttl = DefaultRevocationTTL
	}
	if reporter == nil {
		reporter = SlogReporter{}
	}
	return &service{sink: sink, reporter: reporter, ttl: ttl}
}
