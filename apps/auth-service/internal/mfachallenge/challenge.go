// Package mfachallenge 把「登录阶段的待完成认证事务」收进一个深模块。
//
// 它不再只是「MFA 挑战」：一次未完成的认证可能停在三种状态，而它们共享同一套
// 原子消费、TTL、失败上限与错误映射——
//   - login：密码已通过，还差一个持有因子；
//   - enroll：强制 MFA 但用户没有任何因子，只能受限绑定；
//   - recover：本次使用了恢复码，只能受限恢复并重新绑定。
//
// 调用方只看见 Issue/IssueTransaction/Consume/MarkVerified/Clear 与 Challenge 值对象；
// token 生成、摘要 key、TTL、GETDEL 原子性、四态错误映射全部内聚在模块与 onetime 内部。
// 调用方不得自行拼 key、GETDEL、重试或判过期。
package mfachallenge

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

const (
	// ExpiresInSeconds 是默认的下发相对秒数；TTL 由服务端权威执行。
	// 租户可配置后它只作为 DefaultPolicy 的取值，不再被调用方直接读取。
	ExpiresInSeconds = 300
	// TTL 是待完成事务的默认存储时长。
	TTL = ExpiresInSeconds * time.Second
	// RecoveryTTL 是「本次已完成验证」事实的保留窗口。
	//
	// 用途唯一：签发/响应在中途失败时，客户端用同一个 token 重试只做签发，
	// 不重新消费 TOTP 时间步或恢复码（ADR-0009「同次事务结果可恢复」）。
	// 交付成功后立即 Clear，因此它不是「可重放的成功凭据」。
	RecoveryTTL = 60 * time.Second
	// tokenBytes 是随机 token 的字节数（base64url 后约 43 字符）。
	tokenBytes = 32
	// MaxAttempts 是默认的单事务失败上限。达到上限即作废，必须重新输密码
	// 发起新事务——攻击者拿到 token 也无法离线穷举 TOTP。
	MaxAttempts = 5
)

// Policy 是一次待完成事务的生效策略。它是值对象：一旦解析完成，
// 同一次事务的 TTL 与失败上限就不会再变化。
type Policy struct {
	TTL         time.Duration
	MaxAttempts int
}

// DefaultPolicy 返回安全基线：与引入租户配置前的硬编码值一致，避免行为漂移。
func DefaultPolicy() Policy {
	return Policy{TTL: TTL, MaxAttempts: MaxAttempts}
}

// PolicySource 由装配层注入，模块本身不依赖 tenantadmission。
//
// 契约：返回错误时必须原样上抛（403/503），绝不降级为默认策略——
// 否则一次配置读取故障就会静默放宽租户的失败上限。
type PolicySource interface {
	ChallengePolicy(ctx context.Context, tenantID string) (Policy, error)
}

// Option 定制 service 的内部 seam。
type Option func(*service)

// WithPolicySource 注入租户策略来源。未注入时使用 DefaultPolicy。
func WithPolicySource(src PolicySource) Option {
	return func(s *service) { s.policySource = src }
}

// 事务目的。受限目的（enroll）只能执行绑定动作，不能取得完整凭据。
// 恢复码也走 enroll 目的：区别在错误码与已确认方法，而不在允许的动作集合。
const (
	PurposeLogin  = "login"
	PurposeEnroll = "enroll"
)

// ErrInvalidChallenge 表示事务不存在、已过期、已被消费或 token 非法。
// 这是业务错误（Err 的 nil 语义）；存储不可用绝不降级为此错误。
var ErrInvalidChallenge = errors.New("mfachallenge: invalid or expired challenge")

// Challenge 是令牌载荷。TenantID/UserID/Methods 由服务端写入，调用方不得信任客户端覆盖。
type Challenge struct {
	CredentialVersion int64  `json:"credential_version"`
	TenantID          string `json:"tenant_id"`
	UserID            string `json:"user_id"`
	// Attempts 是本事务已失败的验证次数，由服务端在重签时递增；客户端无法覆盖。
	Attempts int `json:"attempts"`
	// MaxAttempts / TTLSeconds 是签发时固化的策略快照。
	// 重签优先读它们，保证一次事务内策略不因中途改配置而漂移；
	// 旧载荷缺这两个字段时回落到当前策略。
	MaxAttempts int `json:"max_attempts,omitempty"`
	TTLSeconds  int `json:"ttl_seconds,omitempty"`
	// Purpose 决定本次事务允许的动作集合；空值等价于 PurposeLogin（旧载荷兼容）。
	Purpose string `json:"purpose,omitempty"`
	// Methods 是本次事务已完成的真实认证方法（顺序即完成顺序）。
	Methods []string `json:"methods,omitempty"`
	// AuthTime 是原认证完成时间；补充因子不把它改成「刚刚」。
	AuthTime time.Time `json:"auth_time,omitempty"`
	// UserVerified 记录本次是否已有完成 UV 的断言。
	UserVerified bool `json:"uv,omitempty"`
	// Binding 是原授权请求条件（SSO 关闭时完成本次授权必需）。
	Binding *authtxn.Binding `json:"binding,omitempty"`
	// Verified 为真表示本事务的因子验证已经成功，重试只做签发。
	Verified bool `json:"verified,omitempty"`
}

// AttemptsLimit 返回本事务的失败上限：载荷缺失（旧令牌）时回落默认策略。
//
// 调用方（如 handler 的 Retry）用它做前置判定，从而与 Reissue 使用同一上限，
// 不需要自己再读一次租户策略。
func (c Challenge) AttemptsLimit() int {
	if c.MaxAttempts > 0 {
		return c.MaxAttempts
	}
	return DefaultPolicy().MaxAttempts
}

// Issued 是一次签发/重签的结果。
//
// 它把「实际生效的 TTL」与「剩余次数」直接交给调用方，
// 避免调用方为了填响应再读一次策略（那会产生第二次可能失败的依赖）。
type Issued struct {
	Token string
	// ExpiresIn 是下发给客户端的相对秒数，等于本次实际写入的 TTL。
	ExpiresIn int
	// AttemptsLeft 仅 Reissue 填充，表示本次重签后还剩几次尝试机会。
	AttemptsLeft int
}

// PurposeOrDefault 返回归一化后的事务目的。
func (c Challenge) PurposeOrDefault() string {
	if c.Purpose == "" {
		return PurposeLogin
	}
	return c.Purpose
}

// Restricted 报告本事务是否处于受限状态（不得签发完整凭据）。
func (c Challenge) Restricted() bool { return c.PurposeOrDefault() != PurposeLogin }

// AuthContext 把事务中已确认的认证事实转成判定上下文。
// 它只搬运服务端写入的字段，不接受客户端声明。
func (c Challenge) AuthContext() authn.Context {
	return authn.Context{
		TenantID: c.TenantID, UserID: c.UserID,
		AuthTime: c.AuthTime, Methods: append([]string(nil), c.Methods...),
		UserVerified: c.UserVerified, CredentialVersion: c.CredentialVersion,
	}
}

// challengePolicy 声明本 adapter 的领域策略：挑战缺失/已消费是 ErrInvalidChallenge，
// 存储故障只能是 503。四态到语义的对应由 onetime 唯一决定。
var challengePolicy = onetime.Policy{
	NotFound: ErrInvalidChallenge,
	Message:  "MFA challenge store temporarily unavailable",
}

// Store 是本模块的唯一外部 seam。
//
// 契约（由 RunChallengeContract 守护）：
//  1. Issue/IssueTransaction 生成 32 字节随机 token（base64url），以 Digest(token) 为 key，
//     写入 Challenge 并设 TTL；参数非法返回 400，存储/随机源失败返回 503 精确 APIError。
//     生效的 TTL 与失败上限来自 PolicySource（未注入时为 DefaultPolicy），
//     并写进载荷作为本次事务的策略快照。
//  2. Consume 原子「取回并删除」；NotFound → ErrInvalidChallenge；
//     Conflict/Unavailable → 精确 *APIError(STATE_UNAVAILABLE,503)，绝不降级为无效挑战。
//  3. Reissue 在验证失败后按已用次数重签一个新 token；Attempts 达到载荷中的上限
//     即拒绝（401），不再续期。载荷缺上限（旧令牌）时回落当前策略。
//  4. MarkVerified 用同一个 token 写回「验证已完成」事实（短窗口），交付成功后 Clear。
//  5. 调用方不得自行拼 key / GETDEL / 重试 / 判过期（全在 module + onetime 内部）。
type Store interface {
	Issue(ctx context.Context, tenantID, userID string) (token string, err error)
	IssueTransaction(ctx context.Context, c Challenge) (Issued, error)
	Reissue(ctx context.Context, c Challenge) (Issued, error)
	Consume(ctx context.Context, token string) (Challenge, error)
	// Inspect 读取事务但不消费：受限事务允许执行「绑定」这类非终结动作，
	// 只有完成认证的那一步才用 Consume 终结它。
	Inspect(ctx context.Context, token string) (Challenge, error)
	// MarkVerified 把已完成验证的事实写回同一 token，供签发失败后的同次重试恢复。
	MarkVerified(ctx context.Context, token string, c Challenge) error
	// Clear 在凭据已交付后作废该事务，使验证事实不能继续重放。
	Clear(ctx context.Context, token string) error
}

// service 是 Store 的生产实现；cred 是内部 seam，不对外暴露。
// ttl 是 PolicySource 缺失或返回零值时的兜底 TTL；仅契约测试用包内
// newWithTTL 覆写以精确制造过期。
type service struct {
	cred         onetime.Credential
	ttl          time.Duration
	policySource PolicySource
}

// New 是规范构造：可注入任意 Credential（含测试用 ConflictBackend）。
func New(cred onetime.Credential, opts ...Option) Store { return newWithTTL(cred, TTL, opts...) }

// newWithTTL 仅供本包契约测试构造短 TTL 实例，不进入外部 interface。
func newWithTTL(cred onetime.Credential, ttl time.Duration, opts ...Option) Store {
	if ttl <= 0 {
		ttl = TTL
	}
	s := &service{cred: cred, ttl: ttl}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// NewRedisStore 是生产 adapter：Redis GETDEL 原子消费，跨实例共享。
func NewRedisStore(rdb *redis.Client, opts ...Option) Store {
	return New(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts), opts...)
}

// NewMemoryStore 是测试 adapter：进程内原子消费，与生产共用同一 service。
func NewMemoryStore(opts ...Option) Store {
	return New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts), opts...)
}

// challengeKey 是唯一的 key 格式；明文 token 永不入 key。
func challengeKey(token string) string { return "iam:mfa:challenge:" + onetime.Digest(token) }

// newToken 生成密码学安全的随机 token。
func newToken() (string, error) {
	buf := make([]byte, tokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("mfachallenge: random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Issue 签发登录阶段的待完成事务（兼容旧调用：目的为 login、无已确认方法）。
func (s *service) Issue(ctx context.Context, tenantID, userID string) (string, error) {
	issued, err := s.IssueTransaction(ctx, Challenge{
		TenantID: tenantID, UserID: userID,
		Purpose: PurposeLogin, CredentialVersion: domain.CredentialVersionFromContext(ctx),
	})
	if err != nil {
		return "", err
	}
	return issued.Token, nil
}

// IssueTransaction 签发带完整待完成上下文的令牌。
// 任何失败都不返回 token。
func (s *service) IssueTransaction(ctx context.Context, c Challenge) (Issued, error) {
	if c.TenantID == "" || c.UserID == "" {
		return Issued{}, response.NewAPIError(response.CodeValidation, "tenant and user are required", nil)
	}
	if c.Purpose == "" {
		c.Purpose = PurposeLogin
	}
	policy, err := s.resolvePolicy(ctx, c)
	if err != nil {
		return Issued{}, err
	}
	// 把生效策略固化进载荷：一次事务内的 TTL 与上限此后不再变化。
	c.MaxAttempts = policy.MaxAttempts
	c.TTLSeconds = int(policy.TTL / time.Second)
	token, err := s.issue(ctx, c, policy.TTL)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Token: token, ExpiresIn: c.TTLSeconds}, nil
}

// Reissue 在因子验证失败后重签一个新 token，Attempts 为本次失败后的累计次数。
// 达到载荷中的上限即返回 401，要求重新输密码发起新事务——避免攻击者持有
// token 后无限穷举 6 位验证码。
//
// 上限与 TTL 优先取载荷里的策略快照：同一事务内不因中途改配置而漂移。
// 旧载荷缺字段时才回落当前策略（此时才需要 PolicySource）。
func (s *service) Reissue(ctx context.Context, c Challenge) (Issued, error) {
	if c.TenantID == "" || c.UserID == "" {
		return Issued{}, response.NewAPIError(response.CodeValidation, "tenant and user are required", nil)
	}
	maxAttempts := c.MaxAttempts
	ttl := time.Duration(c.TTLSeconds) * time.Second
	if maxAttempts <= 0 || ttl <= 0 {
		policy, err := s.resolvePolicy(ctx, c)
		if err != nil {
			return Issued{}, err
		}
		if maxAttempts <= 0 {
			maxAttempts = policy.MaxAttempts
		}
		if ttl <= 0 {
			ttl = policy.TTL
		}
	}
	if c.Attempts <= 0 || c.Attempts >= maxAttempts {
		return Issued{}, response.NewAPIError(response.CodeInvalidMFAChallenge, "MFA challenge attempts exhausted", nil)
	}
	c.MaxAttempts = maxAttempts
	c.TTLSeconds = int(ttl / time.Second)
	token, err := s.issue(ctx, c, ttl)
	if err != nil {
		return Issued{}, err
	}
	return Issued{Token: token, ExpiresIn: c.TTLSeconds, AttemptsLeft: maxAttempts - c.Attempts}, nil
}

// resolvePolicy 解析本次事务的生效策略：默认基线 → 注入的 PolicySource。
//
// 零值视为「未配置」并保留上一层取值，因此 PolicySource 可以只覆盖其中一个字段。
func (s *service) resolvePolicy(ctx context.Context, c Challenge) (Policy, error) {
	p := DefaultPolicy()
	if s != nil && s.ttl > 0 {
		p.TTL = s.ttl
	}
	if s == nil || s.policySource == nil {
		return p, nil
	}
	got, err := s.policySource.ChallengePolicy(ctx, c.TenantID)
	if err != nil {
		// 原样上抛：配置读取失败绝不能静默退回默认策略。
		return Policy{}, err
	}
	if got.TTL > 0 {
		p.TTL = got.TTL
	}
	if got.MaxAttempts > 0 {
		p.MaxAttempts = got.MaxAttempts
	}
	return p, nil
}

func (s *service) issue(ctx context.Context, c Challenge, ttl time.Duration) (string, error) {
	if s == nil || s.cred == nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store not configured", nil)
	}
	token, err := newToken()
	if err != nil {
		// 底层错误只进日志，不写进 503 的 details（避免泄漏内部状态）。
		return "", response.NewAPIError(response.CodeStateUnavailable, "generate MFA challenge failed", nil)
	}
	if err := s.cred.Issue(ctx, challengeKey(token), c, ttl); err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store temporarily unavailable", nil)
	}
	return token, nil
}

// MarkVerified 用同一 token 写回「本次验证已完成」事实。
// 它不重新验证、不递增次数：重试路径据此只做签发（同次事务结果恢复）。
func (s *service) MarkVerified(ctx context.Context, token string, c Challenge) error {
	if s == nil || s.cred == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store not configured", nil)
	}
	if token == "" {
		return ErrInvalidChallenge
	}
	c.Verified = true
	if err := s.cred.Issue(ctx, challengeKey(token), c, RecoveryTTL); err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store temporarily unavailable", nil)
	}
	return nil
}

// Clear 作废事务（凭据已交付）。删除失败不影响已完成的登录，
// 残留事实受 RecoveryTTL 约束且不能提升认证保证。
func (s *service) Clear(ctx context.Context, token string) error {
	if s == nil || s.cred == nil || token == "" {
		return nil
	}
	return s.cred.Delete(ctx, challengeKey(token))
}

// Consume 原子消费事务。四态映射由 onetime 唯一实现：
// Conflict / Unavailable 一律 503，绝不伪装成「挑战不存在」。
func (s *service) Consume(ctx context.Context, token string) (Challenge, error) {
	if s == nil || s.cred == nil {
		return Challenge{}, response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store not configured", nil)
	}
	if token == "" {
		return Challenge{}, ErrInvalidChallenge
	}
	var out Challenge
	if err := s.cred.Take(ctx, challengeKey(token), &out).Resolve(challengePolicy); err != nil {
		return Challenge{}, err
	}
	return out, nil
}

// Inspect 读取事务但不消费，供受限事务的「绑定」步骤确认目的与归属。
// 它绝不替代 Consume：任何终结动作仍必须走 Take。
func (s *service) Inspect(ctx context.Context, token string) (Challenge, error) {
	if s == nil || s.cred == nil {
		return Challenge{}, response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store not configured", nil)
	}
	inspector, ok := s.cred.(onetime.Inspector)
	if !ok {
		return Challenge{}, response.NewAPIError(response.CodeStateUnavailable, "MFA challenge inspection unavailable", nil)
	}
	if token == "" {
		return Challenge{}, ErrInvalidChallenge
	}
	var out Challenge
	if err := inspector.Inspect(ctx, challengeKey(token), &out).Resolve(challengePolicy); err != nil {
		return Challenge{}, err
	}
	return out, nil
}

var _ Store = (*service)(nil)
