// Package authn 定义「这次认证证明了什么」的唯一可信模型，以及当前策略下的完成判定。
//
// 三类事实不能互相替代（ADR-0008）：
//   - 用户拥有已启用因子（Factors）：可用性，不证明本次认证验证过它；
//   - 本次实际验证的方法与时间（Context.Methods/AuthTime）：认证保证的唯一依据；
//   - 身份域/租户要求（Requirement）：判定是否已满足；用户与客户端不得降低。
//
// 判定结果只有四种：已完成、需补充因子、需受限绑定、需受限恢复。受限状态
// 只能执行指定动作，不能提前取得完整登录凭据（ADR-0009）。
//
// 本包不读数据库、不写会话、不签 Token：它只做判定，让签发方无法各自解释策略。
package authn

import (
	"errors"
	"sort"
	"time"
)

// 已确认的认证方法标识。这些值同时作为 OIDC amr 声明输出，
// 因此不得为了内部方便随意改名。
const (
	// MethodPassword 是密码校验（pwd）。
	MethodPassword = "pwd"
	// MethodTOTP 是本次验证通过的 TOTP 动态码（otp）。
	MethodTOTP = "otp"
	// MethodWebAuthn 是本次通过的 Passkey/安全密钥断言。
	MethodWebAuthn = "webauthn"
	// MethodRecoveryCode 是本次消费的一次性恢复码。它只产生受限恢复事务，
	// 不等于完成正常 MFA（ADR-0009）。
	MethodRecoveryCode = "recovery"
	// MethodFederated 是外部 IdP 完成的认证。外部保证映射默认关闭，
	// 因此它默认只按单因子记账（C4 再按受控映射提升）。
	MethodFederated = "fed"
)

// 因子种类（用户可用性）与认证方法（本次事实）是两套词汇：
// 前者回答「有什么」，后者回答「刚才用了什么」。
const (
	FactorPassword = "password"
	FactorTOTP     = "totp"
	FactorWebAuthn = "webauthn"
)

// 认证保证等级。只有一个布尔位表达「是否达到多因子」，
// 不用版本号或签发时间替代（ADR-0008）。
const (
	AssuranceSingle = "single_factor"
	AssuranceMulti  = "multi_factor"
)

var (
	// ErrIncomplete 表示上下文缺少可信主体或证据，调用方必须重新认证。
	ErrIncomplete = errors.New("authn: incomplete authentication context")
)

// Context 是一次认证的可信事实集合。
// 只能由受控验证链路（密码/因子/Passkey/联邦适配器）产生，浏览器不能填写。
type Context struct {
	TenantID          string
	UserID            string
	AuthTime          time.Time
	Methods           []string
	UserVerified      bool
	CredentialVersion int64
}

// NewContext 建立只含一个已验证方法的上下文。
func NewContext(tenantID, userID string, credentialVersion int64, at time.Time, method string) Context {
	c := Context{
		TenantID: tenantID, UserID: userID,
		CredentialVersion: credentialVersion, AuthTime: at.UTC(),
	}
	return c.Verified(method, at, false)
}

// Has 报告本次是否验证过该方法。
func (c Context) Has(method string) bool {
	for _, m := range c.Methods {
		if m == method {
			return true
		}
	}
	return false
}

// Verified 返回追加了本次验证事实的副本。
// AuthTime 取最早的一次验证时间：补充因子不把原认证时间改成「刚刚」，
// 否则 Refresh/Touch 之后的认证新鲜度判断会被静默放宽（C36）。
func (c Context) Verified(method string, at time.Time, userVerified bool) Context {
	next := c.Clone()
	if !next.Has(method) {
		next.Methods = append(next.Methods, method)
	}
	if at.IsZero() {
		at = time.Now()
	}
	if next.AuthTime.IsZero() || at.Before(next.AuthTime) {
		next.AuthTime = at.UTC()
	}
	if userVerified {
		next.UserVerified = true
	}
	return next
}

// Clone 返回独立副本，避免调用方共享切片。
func (c Context) Clone() Context {
	next := c
	if len(c.Methods) > 0 {
		next.Methods = append([]string(nil), c.Methods...)
	}
	return next
}

// Without 返回移除了指定方法的副本。
//
// 用途唯一：恢复码授权的是「重新绑定」，重新绑定并确认新因子后，最终证据是
// 密码 + 新因子；恢复码本身不是可复用的认证保证，必须从完成证据中移除。
func (c Context) Without(method string) Context {
	next := c.Clone()
	if len(next.Methods) == 0 {
		return next
	}
	filtered := next.Methods[:0]
	for _, m := range next.Methods {
		if m != method {
			filtered = append(filtered, m)
		}
	}
	next.Methods = filtered
	return next
}

// Validate 检查上下文是否足以作为签发依据：主体、身份域、代际与至少一条证据。
func (c Context) Validate() error {
	if c.TenantID == "" || c.UserID == "" || c.CredentialVersion <= 0 || len(c.Methods) == 0 {
		return ErrIncomplete
	}
	return nil
}

// Factors 是用户在权威存储中「当前可用」的因子集合，不表示本次已验证。
type Factors struct {
	Password bool
	TOTP     bool
	WebAuthn bool
}

// Any 报告是否存在任何可用登录因子。
func (f Factors) Any() bool { return f.Password || f.TOTP || f.WebAuthn }

// Available 返回还能推进本次认证的因子种类，按固定顺序输出便于前端稳定渲染。
// 已在本事务验证过且已满足的因子不再出现：这就是「不要求用户不拥有的 TOTP」
// 与「不重复索要已验证因子」的同一条规则（C03）。
func (f Factors) Available(c Context, allowed ...string) []string {
	permit := func(factor string) bool {
		if len(allowed) == 0 {
			return true
		}
		for _, a := range allowed {
			if a == factor {
				return true
			}
		}
		return false
	}
	out := make([]string, 0, 3)
	// 密码不是 MFA 因子，不受白名单限制。
	if f.Password && !c.Has(MethodPassword) {
		out = append(out, FactorPassword)
	}
	if f.TOTP && !c.Has(MethodTOTP) && permit(FactorTOTP) {
		out = append(out, FactorTOTP)
	}
	// 仅有 UP 的断言不构成 MFA；若策略要求，允许再断言一次以取得本次 UV。
	if f.WebAuthn && (!c.Has(MethodWebAuthn) || !c.UserVerified) && permit(FactorWebAuthn) {
		out = append(out, FactorWebAuthn)
	}
	sort.Strings(out)
	return out
}

// Requirement 是当前身份域/租户/组织对认证的最低要求。
// 资源级要求在对应访问时另判（D）。
type Requirement struct {
	RequireMFA bool
	// AllowedFactors 是允许用于满足 MFA 的因子白名单；空表示全部允许。
	// 由租户策略与各组织策略取交集得到，不能降低身份域最低要求。
	AllowedFactors []string
}

// State 是统一完成判定的结果。
type State string

const (
	// StateCompleted 表示认证已完成且仍有效，可以签发完整凭据。
	StateCompleted State = "completed"
	// StateNeedsFactor 表示还差一个用户实际拥有的因子。
	StateNeedsFactor State = "needs_factor"
	// StateNeedsEnrollment 表示强制 MFA 但用户没有任何因子：只能进入受限绑定。
	StateNeedsEnrollment State = "needs_enrollment"
	// StateNeedsRecovery 表示本次使用了恢复码：只能进入受限恢复并重新绑定。
	StateNeedsRecovery State = "needs_recovery"
)

// Decision 是判定结果。只有 StateCompleted 允许签发完整凭据。
type Decision struct {
	State     State
	Assurance string
	// Available 是 StateNeedsFactor 时用户实际可选、且能推进认证的因子。
	Available []string
}

// Complete 报告是否允许签发完整凭据。
func (d Decision) Complete() bool { return d.State == StateCompleted }

// Evaluate 按当前要求判定一次认证是否完成。
//
// 已确认规则（ADR-0009）：
//   - 密码 + 本次 TOTP 或安全密钥断言 → 多因子；
//   - 本次断言完成 UV 的独立 Passkey → 单独满足多因子；
//   - 仅 UP 的断言不记为 MFA，可与密码等独立因子组合；
//   - 恢复码 → 一律进入受限恢复，即使同时有其它证据；
//   - 强制 MFA 且无可用因子 → 受限绑定，不返回「联系管理员」式的死锁。
func Evaluate(c Context, req Requirement, f Factors) Decision {
	if c.Has(MethodRecoveryCode) {
		return Decision{State: StateNeedsRecovery, Available: f.Available(c, req.AllowedFactors...)}
	}
	if satisfiesMultiFactor(c, req.AllowedFactors) {
		return Decision{State: StateCompleted, Assurance: AssuranceMulti}
	}
	if !req.RequireMFA {
		return Decision{State: StateCompleted, Assurance: AssuranceSingle}
	}
	available := f.Available(c, req.AllowedFactors...)
	if len(available) == 0 {
		return Decision{State: StateNeedsEnrollment}
	}
	return Decision{State: StateNeedsFactor, Available: available}
}

// SatisfiesMultiFactor 判断当前认证上下文是否已满足多因子要求（与 Evaluate 同源）。
func SatisfiesMultiFactor(c Context, allowed ...string) bool {
	return satisfiesMultiFactor(c, allowed)
}

// satisfiesMultiFactor 判断本次证据是否已构成多因子。
// 被策略禁止的因子不能构成完成：否则管理员关闭 TOTP 后用户仍可用旧 TOTP 登录。
func satisfiesMultiFactor(c Context, allowed []string) bool {
	permit := func(factor string) bool {
		if len(allowed) == 0 {
			return true
		}
		for _, a := range allowed {
			if a == factor {
				return true
			}
		}
		return false
	}
	totpOK := c.Has(MethodTOTP) && permit(FactorTOTP)
	webauthnOK := c.Has(MethodWebAuthn) && permit(FactorWebAuthn)
	if c.Has(MethodPassword) && (totpOK || webauthnOK) {
		return true
	}
	// 独立 Passkey 必须本次完成 UV；注册时或历史 UV 不能代替（C40）。
	return webauthnOK && c.UserVerified
}
