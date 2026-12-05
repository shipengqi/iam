package oidc

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// ErrCodeNotFound 是「授权码不存在/已过期/已被消费」的领域错误。
var ErrCodeNotFound = errors.New("oidc: code not found or expired")

// codePolicy 声明本 adapter 的领域策略：码缺失是 ErrCodeNotFound，存储故障只能是 503。
// 四态到语义的对应由 onetime 唯一决定。
var codePolicy = onetime.Policy{
	NotFound: ErrCodeNotFound,
	Message:  "credential store temporarily unavailable",
	Details:  map[string]any{"kind": "auth_code"},
}

// RedisCodeStore 是持有 onetime.Credential 的薄壳：授权码一次性消费的原子性、
// TTL 与冲突语义全部由 onetime 负责，生产与测试共用同一套实现。
type RedisCodeStore struct{ cred onetime.Credential }

// NewCodeStore 是规范构造函数，可注入任意 Credential。
func NewCodeStore(cred onetime.Credential) *RedisCodeStore {
	return &RedisCodeStore{cred: cred}
}

// NewRedisCodeStore 是生产便捷构造。
func NewRedisCodeStore(rdb *redis.Client) *RedisCodeStore {
	return NewCodeStore(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts))
}

// MemoryCodeStore 是测试用进程内实现（基于 MemoryBackend，不是旧的独立实现）。
type MemoryCodeStore = RedisCodeStore

// NewMemoryCodeStore 构造基于 MemoryBackend 的测试 store。
func NewMemoryCodeStore() *MemoryCodeStore {
	return NewCodeStore(onetime.New(onetime.NewMemoryBackend(), onetime.DefaultMaxAttempts))
}

type storedCode struct {
	Req    AuthRequest `json:"req"`
	UserID string      `json:"user_id"`
}

// codeKey 以摘要为键：授权码是一次性凭据，明文不得出现在 Redis key 中。
func codeKey(code string) string { return "iam:oidc:code:" + onetime.Digest(code) }

// Save 写入授权码与 TTL。
func (s *RedisCodeStore) Save(ctx context.Context, code string, req AuthRequest, userID string, ttl time.Duration) error {
	if s == nil || s.cred == nil {
		return errors.New("oidc: code store not configured")
	}
	if code == "" || userID == "" {
		return errors.New("oidc: empty code/user")
	}
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return s.cred.Issue(ctx, codeKey(code), storedCode{Req: req, UserID: userID}, ttl)
}

// Consume 原子取回并删除授权码。
func (s *RedisCodeStore) Consume(ctx context.Context, code string) (AuthRequest, string, error) {
	if s == nil || s.cred == nil {
		return AuthRequest{}, "", response.NewAPIError(response.CodeStateUnavailable, "code store not configured", nil)
	}
	var stored storedCode
	if err := s.cred.Take(ctx, codeKey(code), &stored).Resolve(codePolicy); err != nil {
		return AuthRequest{}, "", err
	}
	return stored.Req, stored.UserID, nil
}

var _ CodeStore = (*RedisCodeStore)(nil)

func (s *RedisCodeStore) Inspect(ctx context.Context, code string) (AuthRequest, string, error) {
	inspector, ok := s.cred.(onetime.Inspector)
	if !ok {
		return AuthRequest{}, "", response.NewAPIError(response.CodeStateUnavailable, "code inspection unavailable", nil)
	}
	var stored storedCode
	if err := inspector.Inspect(ctx, codeKey(code), &stored).Resolve(codePolicy); err != nil {
		return AuthRequest{}, "", err
	}
	return stored.Req, stored.UserID, nil
}
