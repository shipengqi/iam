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

// DefaultRevocationTTL 覆盖最长 refresh 寿命（7 天）与时钟偏差。
// 撤销状态早于凭据过期消失会让未使用的长期凭据复活，因此不能用 1 小时标记。
const DefaultRevocationTTL = 8 * 24 * time.Hour

// Reason 只用于审计/日志/测试断言，不影响撤销语义——调用方不传「怎么撤销」。
type Reason string

const (
	ReasonPasswordChanged Reason = "password_changed"
	ReasonPasswordReset   Reason = "password_reset"
	ReasonDisabled        Reason = "disabled"
	ReasonDeleted         Reason = "deleted"
	ReasonLogout          Reason = "logout"
	ReasonLogoutAll       Reason = "logout_all"
	ReasonRefreshReplay   Reason = "refresh_replay"
)

// Target 是撤销范围的唯一判定依据。UserID 只用于归属校验和 DB 版本递增的
// 定位，绝不因为「传了 UserID」就把会话/链/单 Token 扩大成账号全局作废。
type Target string

const (
	// TargetAccount 递增账号权威凭据代际并写用户标记；全部旧代际认证失效。
	TargetAccount Target = "account"
	// TargetSession 只作废可信登录会话及其关联凭据。
	TargetSession Target = "session"
	// TargetFamily 只作废一条 refresh 轮换链及其关联访问凭据。
	TargetFamily Target = "family"
	// TargetToken 只作废明确且获准的单个 Token（RFC 7009）。
	TargetToken Target = "token"
)

// Scope 是调用方唯一需要构造的输入。
type Scope struct {
	TenantID  string
	UserID    string // 归属/权限判断，不决定范围
	SessionID string // TargetSession 的关键目标
	FamilyID  string // TargetFamily 的关键目标
	JTI       string // TargetToken 的关键目标，或其它范围的精确附属目标
	Target    Target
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
			"target":    string(scope.Target),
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
