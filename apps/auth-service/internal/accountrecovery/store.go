// Package accountrecovery 实现账号恢复：一次性令牌、邮箱验证与密码重置。
// 令牌只以 SHA-256 摘要形式入 Redis，明文仅出现在发给用户的链接中。
//
// 令牌按 Purpose 分区、互不顶替，各有独立 TTL。邮箱验证与密码恢复都由
// Completion 的持久回执保证单次变更；同一 Purpose + 同一用户只保留最新
// 一枚令牌（Issue 时撤销旧令牌），成功提交后也不延长其原 TTL。
package accountrecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// Purpose 区分令牌用途；不同用途的令牌无法互相消费。
type Purpose string

const (
	PurposePasswordReset Purpose = "password_reset"
	PurposeEmailVerify   Purpose = "email_verify"
)

// DefaultTTL 是密码重置令牌的有效期（15 分钟，符合架构 §16.3）。
const DefaultTTL = 15 * time.Minute

// VerifyTTL 是邮箱验证令牌的有效期（24 小时）。
const VerifyTTL = 24 * time.Hour

var ErrInvalidToken = errors.New("accountrecovery: invalid or expired token")

// takePolicy 声明本 adapter 的领域策略：令牌缺失是 ErrInvalidToken，存储故障只能是 503。
var takePolicy = onetime.Policy{
	NotFound: ErrInvalidToken,
	Message:  "credential store temporarily unavailable",
}

// Store 保存恢复权。邮箱验证与改密都由 Completion 的持久回执保证单次
// 变更：先 Inspect 校验原 TTL 内仍是最新恢复权，再与受保护变更同事务提交；
// 提交失败不消费链接，响应丢失可凭回执恢复，同一令牌不能再次变更或验证
// 改绑后的新邮箱。
type Store interface {
	Issue(ctx context.Context, tenantID string, p Purpose, tokenHash, userID string, ttl time.Duration) error
	Take(ctx context.Context, tenantID string, p Purpose, tokenHash string) (string, error)
	Inspect(ctx context.Context, tenantID string, p Purpose, tokenHash string) (string, error)
}

// HashToken 把明文令牌转成存储用的摘要。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func redisKey(tenantID string, p Purpose, tokenHash string) string {
	return fmt.Sprintf("iam:account-recovery:%s:%s:%s", tenantID, p, tokenHash)
}

func latestKey(tenantID string, p Purpose, userID string) string {
	// 邮箱验证令牌的载荷格式为 "userID\x00email"，latest 键只按 userID 追踪，
	// 这样用户改绑邮箱后重发验证链接仍会撤销该用户的上一枚旧链接。
	if idx := strings.IndexByte(userID, '\x00'); idx >= 0 {
		userID = userID[:idx]
	}
	return fmt.Sprintf("iam:account-recovery:latest:%s:%s:%s", tenantID, p, userID)
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func sameEmail(a, b string) bool {
	return normalizeEmail(a) == normalizeEmail(b)
}

func emailDigest(email string) string {
	return HashToken(normalizeEmail(email))
}

func encodeEmailVerifySubject(userID, email string) string {
	return userID + "\x00" + normalizeEmail(email)
}

func decodeEmailVerifySubject(raw string) (userID, email string) {
	if id, mail, ok := strings.Cut(raw, "\x00"); ok {
		return id, mail
	}
	return raw, ""
}

// RedisStore 持有 onetime.Credential：原子性/过期/重试全在 module 内，
// 本包只做「四态 -> 领域错误」映射与 latest 令牌追踪。
type RedisStore struct {
	cred   onetime.Credential
	latest onetime.Credential
}

// NewStore 是规范构造函数，可注入任意 Credential（含 MemoryBackend/ConflictBackend）。
func NewStore(cred onetime.Credential) *RedisStore {
	return &RedisStore{cred: cred, latest: cred}
}

// NewStoreWithLatest 允许 latest 追踪使用独立凭据实例。
func NewStoreWithLatest(cred, latest onetime.Credential) *RedisStore {
	return &RedisStore{cred: cred, latest: latest}
}

// NewRedisStore 是生产便捷构造：Redis backend + onetime 默认重试策略。
func NewRedisStore(rdb *redis.Client) *RedisStore {
	backend := onetime.NewRedisBackend(rdb)
	return NewStore(onetime.New(backend, onetime.DefaultMaxAttempts))
}

// Issue 写入用户 ID 并撤销该用户同 Purpose 的上一枚令牌。TTL 由后端负责。
func (s *RedisStore) Issue(ctx context.Context, tenantID string, p Purpose, tokenHash, userID string, ttl time.Duration) error {
	if s == nil || s.cred == nil || s.latest == nil {
		return errors.New("accountrecovery: store not configured")
	}
	if tenantID == "" || tokenHash == "" || userID == "" {
		return errors.New("accountrecovery: empty tenant/token/user")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	var previous string
	if res := s.latest.Take(ctx, latestKey(tenantID, p, userID), &previous); res.OK() && previous != "" {
		_ = s.cred.Delete(ctx, redisKey(tenantID, p, previous))
	}
	if err := s.cred.Issue(ctx, redisKey(tenantID, p, tokenHash), userID, ttl); err != nil {
		return err
	}
	return s.latest.Issue(ctx, latestKey(tenantID, p, userID), tokenHash, ttl)
}

// Take 原子消费；NotFound 是领域错误，Conflict/Unavailable 是可重试 503。
func (s *RedisStore) Take(ctx context.Context, tenantID string, p Purpose, tokenHash string) (string, error) {
	if s == nil || s.cred == nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "credential store not configured", nil)
	}
	var userID string
	if err := s.cred.Take(ctx, redisKey(tenantID, p, tokenHash), &userID).Resolve(takePolicy); err != nil {
		return "", err
	}
	return userID, nil
}

// MemoryStore 是测试用进程内实现，与 RedisStore 共用同一套 onetime 语义。
type MemoryStore = RedisStore

// NewMemoryStore 构造基于 MemoryBackend 的测试 store。
func NewMemoryStore() *MemoryStore {
	return NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

var _ Store = (*RedisStore)(nil)

// Inspect 只证明当前最新且未过期的恢复权，不提前消费。Completion
// 的数据库回执是改密单次提交的权威；不得用 Inspect 代替邮箱验证的 Take。
func (s *RedisStore) Inspect(ctx context.Context, tenantID string, p Purpose, tokenHash string) (string, error) {
	if s == nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "credential store not configured", nil)
	}
	cred, ok := s.cred.(onetime.Inspector)
	latest, latestOK := s.latest.(onetime.Inspector)
	if !ok || !latestOK {
		return "", response.NewAPIError(response.CodeStateUnavailable, "credential inspection unavailable", nil)
	}
	var userID string
	if err := cred.Inspect(ctx, redisKey(tenantID, p, tokenHash), &userID).Resolve(takePolicy); err != nil {
		return "", err
	}
	var current string
	if err := latest.Inspect(ctx, latestKey(tenantID, p, userID), &current).Resolve(takePolicy); err != nil {
		return "", err
	}
	if current != tokenHash || userID == "" {
		return "", ErrInvalidToken
	}
	return userID, nil
}
