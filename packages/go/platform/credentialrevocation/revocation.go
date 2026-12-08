// Package credentialrevocation 把「主体已作废」的范围、顺序、失败策略与跨服务投递
// 收进一个深模块。调用方只构造 Scope 并写一行 Revoke，不表达顺序、范围展开或重试细节。
package credentialrevocation

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/authoritative"
)

// DefaultRevocationTTL 必须覆盖租户可配置的最长 refresh 寿命
// （domain.MaxTokenRefreshTTL），再加一天的时钟偏差余量。
// 撤销状态早于凭据过期消失会让未使用的长期凭据复活，因此不能用 1 小时标记；
// 这里与 auth-service 的同名常量同源，任何一处放宽 refresh 上限都必须同步。
const DefaultRevocationTTL = domain.MaxTokenRefreshTTL + 24*time.Hour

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
	// ErrUnavailable 是权威状态不可用哨兵的唯一别名，供 errors.Is 与测试断言；
	// 对外错误仍是精确 *APIError，由 authoritative 包统一构造。
	ErrUnavailable = authoritative.ErrUnavailable
	// ErrInvalidScope 表示调用方传入的 Scope 不足以建立任何撤销不变量。
	ErrInvalidScope = errors.New("credential revocation: invalid scope")
)

// UnavailableError 保留本包名，但只委托共享 seam：错误类型、状态码/错误码、
// Cause wrapping 与哨兵都只有一个 owner（authoritative）。
func UnavailableError(scope Scope, step string, cause error) error {
	return authoritative.Unavailable(authoritative.Scope{
		Domain:   "credential_revocation",
		TenantID: scope.TenantID,
		UserID:   scope.UserID,
		Reason:   string(scope.Reason),
		Target:   string(scope.Target),
	}, step, cause)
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
