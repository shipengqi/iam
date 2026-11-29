// Package passwordreset 实现找回密码的一次性令牌与重置流程。
// 令牌只以 SHA-256 摘要形式入 Redis，明文仅出现在发给用户的邮件链接中。
package passwordreset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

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

// RedisStore 用 Redis 跨实例共享一次性令牌，GETDEL 保证原子消费。
type RedisStore struct{ rdb *redis.Client }

func NewRedisStore(rdb *redis.Client) *RedisStore { return &RedisStore{rdb: rdb} }

func (s *RedisStore) Save(ctx context.Context, tenantID, tokenHash, userID string, ttl time.Duration) error {
	if s == nil || s.rdb == nil || tenantID == "" || tokenHash == "" || userID == "" {
		return errors.New("passwordreset: redis store not configured")
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return s.rdb.Set(ctx, redisKey(tenantID, tokenHash), userID, ttl).Err()
}

func (s *RedisStore) Take(ctx context.Context, tenantID, tokenHash string) (string, error) {
	if s == nil || s.rdb == nil {
		return "", ErrInvalidToken
	}
	userID, err := s.rdb.GetDel(ctx, redisKey(tenantID, tokenHash)).Result()
	if errors.Is(err, redis.Nil) {
		return "", ErrInvalidToken
	}
	if err != nil {
		return "", err
	}
	return userID, nil
}

var _ Store = (*RedisStore)(nil)

// MemoryStore 进程内实现，供单测使用。
type MemoryStore struct {
	mu     sync.Mutex
	tokens map[string]entry
}

type entry struct {
	userID  string
	expires time.Time
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{tokens: map[string]entry{}} }

func (s *MemoryStore) Save(ctx context.Context, tenantID, tokenHash, userID string, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[redisKey(tenantID, tokenHash)] = entry{userID: userID, expires: time.Now().Add(ttl)}
	return nil
}

func (s *MemoryStore) Take(ctx context.Context, tenantID, tokenHash string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := redisKey(tenantID, tokenHash)
	e, ok := s.tokens[key]
	delete(s.tokens, key) // 无论是否过期都消费，杜绝重放
	if !ok || time.Now().After(e.expires) {
		return "", ErrInvalidToken
	}
	return e.userID, nil
}

var _ Store = (*MemoryStore)(nil)
