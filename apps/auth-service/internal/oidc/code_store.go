package oidc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// ErrCodeNotFound 是「授权码不存在/已过期/已被消费」的领域错误。
var ErrCodeNotFound = errors.New("oidc: code not found or expired")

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

func codeKey(code string) string { return "iam:oidc:code:" + code }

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
	switch r := s.cred.Take(ctx, codeKey(code), &stored); r.Outcome {
	case onetime.OutcomeConsumed:
		return stored.Req, stored.UserID, nil
	case onetime.OutcomeNotFound:
		return AuthRequest{}, "", ErrCodeNotFound
	case onetime.OutcomeConflict, onetime.OutcomeUnavailable:
		reason := ""
		if r.Err != nil {
			reason = r.Err.Error()
		}
		return AuthRequest{}, "", response.NewAPIError(response.CodeStateUnavailable,
			"credential store temporarily unavailable",
			map[string]any{"outcome": r.Outcome.String(), "reason": reason, "kind": "auth_code"})
	default:
		return AuthRequest{}, "", response.NewAPIError(response.CodeStateUnavailable,
			fmt.Sprintf("unknown credential outcome: %s", r.Outcome.String()), nil)
	}
}

var _ CodeStore = (*RedisCodeStore)(nil)
