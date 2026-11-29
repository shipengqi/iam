// Package passwordreset 实现找回密码的一次性令牌与重置流程。
// 令牌只以 SHA-256 摘要形式入 Redis，明文仅出现在发给用户的邮件链接中。
package passwordreset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// DefaultTTL 是重置令牌的有效期（15 分钟，符合架构 §16.3）。
const DefaultTTL = 15 * time.Minute

var ErrInvalidToken = errors.New("passwordreset: invalid or expired token")

// Store 保存一次性重置令牌。Take 必须原子地取出并删除，防止重放。
type Store interface {
	Save(ctx context.Context, tenantID, tokenHash, userID string, ttl time.Duration) error
	Take(ctx context.Context, tenantID, tokenHash string) (string, error)
}

// HashToken 把明文令牌转成存储用的摘要。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func redisKey(tenantID, tokenHash string) string {
	return fmt.Sprintf("iam:password-reset:%s:%s", tenantID, tokenHash)
}

// RedisStore 是持有 onetime.Credential 的薄壳：原子性/过期/重试全在 module 内，
// 本包只做「四态 -> 领域错误」映射。
type RedisStore struct{ cred onetime.Credential }

// NewStore 是规范构造函数，可注入任意 Credential（含 MemoryBackend/ConflictBackend）。
func NewStore(cred onetime.Credential) *RedisStore { return &RedisStore{cred: cred} }

// NewRedisStore 是生产便捷构造：Redis backend + onetime 默认重试策略。
func NewRedisStore(rdb *redis.Client) *RedisStore {
	return NewStore(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts))
}

// Save 写入用户 ID，TTL 由 onetime 后端负责。
func (s *RedisStore) Save(ctx context.Context, tenantID, tokenHash, userID string, ttl time.Duration) error {
	if s == nil || s.cred == nil {
		return errors.New("passwordreset: store not configured")
	}
	if tenantID == "" || tokenHash == "" || userID == "" {
		return errors.New("passwordreset: empty tenant/token/user")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return s.cred.Issue(ctx, redisKey(tenantID, tokenHash), userID, ttl)
}

// Take 原子消费；NotFound 是领域错误，Conflict/Unavailable 是可重试 503。
func (s *RedisStore) Take(ctx context.Context, tenantID, tokenHash string) (string, error) {
	if s == nil || s.cred == nil {
		return "", response.NewAPIError(response.CodeStateUnavailable, "credential store not configured", nil)
	}
	var userID string
	switch r := s.cred.Take(ctx, redisKey(tenantID, tokenHash), &userID); r.Outcome {
	case onetime.OutcomeConsumed:
		return userID, nil
	case onetime.OutcomeNotFound:
		return "", ErrInvalidToken
	case onetime.OutcomeConflict, onetime.OutcomeUnavailable:
		reason := ""
		if r.Err != nil {
			reason = r.Err.Error()
		}
		return "", response.NewAPIError(response.CodeStateUnavailable,
			"credential store temporarily unavailable",
			map[string]any{"outcome": r.Outcome.String(), "reason": reason})
	default:
		return "", response.NewAPIError(response.CodeStateUnavailable, "unknown credential outcome", nil)
	}
}

// MemoryStore 是测试用进程内实现，与 RedisStore 共用同一套 onetime 语义。
type MemoryStore = RedisStore

// NewMemoryStore 构造基于 MemoryBackend 的测试 store。
func NewMemoryStore() *MemoryStore {
	return NewStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

var _ Store = (*RedisStore)(nil)
