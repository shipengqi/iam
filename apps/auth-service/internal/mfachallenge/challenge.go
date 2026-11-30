// Package mfachallenge 把登录阶段强制 MFA 挑战的签发与原子消费收进一个深模块。
//
// 调用方只看见 Issue / Consume 两个方法与 Challenge 值对象；token 生成、摘要 key、
// 300s TTL、GETDEL 原子性、四态错误映射全部内聚在模块与 onetime 内部。
// 调用方不得自行拼 key、GETDEL、重试或判过期。
package mfachallenge

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

const (
	// ExpiresInSeconds 是下发给前端的相对秒数；TTL 由服务端权威执行。
	ExpiresInSeconds = 300
	// TTL 是挑战凭据的实际存储时长。
	TTL = ExpiresInSeconds * time.Second
	// tokenBytes 是随机 token 的字节数（base64url 后约 43 字符）。
	tokenBytes = 32
	// MaxAttempts 是单个挑战允许的失败次数。达到上限即作废，必须重新输密码
	// 发起新挑战——攻击者拿到 mfa_token 也无法离线穷举 TOTP。
	MaxAttempts = 5
)

// ErrInvalidChallenge 表示挑战不存在、已过期、已被消费或 token 非法。
// 这是业务错误（Err 的 nil 语义）；存储不可用绝不降级为此错误。
var ErrInvalidChallenge = errors.New("mfachallenge: invalid or expired challenge")

// Challenge 是令牌载荷。TenantID / UserID 由服务端写入，调用方不得信任客户端覆盖。
// 刻意不存 origin：前端状态机已从 intent.sso 自持 origin，后端再存即第二真相源。
type Challenge struct {
	CredentialVersion int64  `json:"credential_version"`
	TenantID          string `json:"tenant_id"`
	UserID            string `json:"user_id"`
	// Attempts 是本挑战已失败的验证次数，由服务端在重签时递增；客户端无法覆盖。
	Attempts int `json:"attempts"`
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
//  1. Issue 生成 32 字节随机 token（base64url），以 Digest(token) 为 key，
//     写入 Challenge 并设 TTL；参数非法返回 400，存储/随机源失败返回 503 精确 APIError。
//  2. Consume 原子「取回并删除」；NotFound → ErrInvalidChallenge；
//     Conflict/Unavailable → 精确 *APIError(STATE_UNAVAILABLE,503)，绝不降级为无效挑战。
//  3. Reissue 在验证失败后按已用次数重签一个新 token；Attempts 达到 MaxAttempts
//     即拒绝（401），不再续期。
//  4. 调用方不得自行拼 key / GETDEL / 重试 / 判过期（全在 module + onetime 内部）。
type Store interface {
	Issue(ctx context.Context, tenantID, userID string) (token string, err error)
	Reissue(ctx context.Context, c Challenge) (token string, err error)
	Consume(ctx context.Context, token string) (Challenge, error)
}

// service 是 Store 的生产实现；cred 是内部 seam，不对外暴露。
// ttl 默认等于 TTL；仅契约测试用包内 newWithTTL 覆写以精确制造过期。
type service struct {
	cred onetime.Credential
	ttl  time.Duration
}

// New 是规范构造：可注入任意 Credential（含测试用 ConflictBackend）。
func New(cred onetime.Credential) Store { return newWithTTL(cred, TTL) }

// newWithTTL 仅供本包契约测试构造短 TTL 实例，不进入外部 interface。
func newWithTTL(cred onetime.Credential, ttl time.Duration) Store {
	if ttl <= 0 {
		ttl = TTL
	}
	return &service{cred: cred, ttl: ttl}
}

// NewRedisStore 是生产 adapter：Redis GETDEL 原子消费，跨实例共享。
func NewRedisStore(rdb *redis.Client) Store {
	return New(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts))
}

// NewMemoryStore 是测试 adapter：进程内原子消费，与生产共用同一 service。
func NewMemoryStore() Store {
	return New(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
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

// Issue 签发挑战并返回明文 token；任何失败都不返回 token。
func (s *service) Issue(ctx context.Context, tenantID, userID string) (string, error) {
	if tenantID == "" || userID == "" {
		return "", response.NewAPIError(response.CodeValidation, "tenant and user are required", nil)
	}
	return s.issue(ctx, Challenge{TenantID: tenantID, UserID: userID, CredentialVersion: domain.CredentialVersionFromContext(ctx)})
}

// Reissue 在 TOTP 验证失败后重签一个新 token，Attempts 为本次失败后的累计次数。
// 达到 MaxAttempts 即返回 401，要求重新输密码发起新挑战——避免攻击者持有
// mfa_token 后无限穷举 6 位验证码。
func (s *service) Reissue(ctx context.Context, c Challenge) (string, error) {
	if c.TenantID == "" || c.UserID == "" {
		return "", response.NewAPIError(response.CodeValidation, "tenant and user are required", nil)
	}
	if c.Attempts <= 0 || c.Attempts >= MaxAttempts {
		return "", response.NewAPIError(response.CodeInvalidMFAChallenge, "MFA challenge attempts exhausted", nil)
	}
	return s.issue(ctx, c)
}

func (s *service) issue(ctx context.Context, c Challenge) (string, error) {
	if s == nil || s.cred == nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store not configured", nil)
	}
	token, err := newToken()
	if err != nil {
		// 底层错误只进日志，不写进 503 的 details（避免泄漏内部状态）。
		return "", response.NewAPIError(response.CodeStateUnavailable, "generate MFA challenge failed", nil)
	}
	if err := s.cred.Issue(ctx, challengeKey(token), c, s.ttl); err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store temporarily unavailable", nil)
	}
	return token, nil
}

// Consume 原子消费挑战。四态映射由 onetime 唯一实现：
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

var _ Store = (*service)(nil)
