package webauthn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// RedisSessionStore 是持有 onetime.Credential 的薄壳：跨实例仪式数据一次性消费，
// 原子性/过期/重试都在 onetime 内，这里只做四态到领域错误的映射。
type RedisSessionStore struct{ cred onetime.Credential }

// NewSessionStore 是规范构造函数，可注入任意 Credential。
func NewSessionStore(cred onetime.Credential) *RedisSessionStore {
	return &RedisSessionStore{cred: cred}
}

// NewRedisSessionStore 是生产便捷构造。
func NewRedisSessionStore(rdb *redis.Client) *RedisSessionStore {
	return NewSessionStore(onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts))
}

func redisSessionKey(tenantID, ceremony, id string) string {
	return fmt.Sprintf("iam:webauthn:%s:%s:%s", tenantID, ceremony, id)
}

func (s *RedisSessionStore) Save(ctx context.Context, tenantID, ceremony, id string, data webauthn.SessionData, ttl time.Duration) error {
	if s == nil || s.cred == nil {
		return errors.New("webauthn: session store not configured")
	}
	if tenantID == "" || ceremony == "" || id == "" {
		return errors.New("webauthn: empty tenant/ceremony/id")
	}
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	return s.cred.Issue(ctx, redisSessionKey(tenantID, ceremony, id), data, ttl)
}

func (s *RedisSessionStore) Take(ctx context.Context, tenantID, ceremony, id string) (webauthn.SessionData, error) {
	if s == nil || s.cred == nil {
		return webauthn.SessionData{}, response.NewAPIError(response.CodeStateUnavailable, "session store not configured", nil)
	}
	var data webauthn.SessionData
	switch r := s.cred.Take(ctx, redisSessionKey(tenantID, ceremony, id), &data); r.Outcome {
	case onetime.OutcomeConsumed:
		return data, nil
	case onetime.OutcomeNotFound:
		return webauthn.SessionData{}, ErrSessionInvalid
	case onetime.OutcomeConflict, onetime.OutcomeUnavailable:
		reason := ""
		if r.Err != nil {
			reason = r.Err.Error()
		}
		return webauthn.SessionData{}, response.NewAPIError(response.CodeStateUnavailable,
			"credential store temporarily unavailable",
			map[string]any{"outcome": r.Outcome.String(), "reason": reason})
	default:
		return webauthn.SessionData{}, response.NewAPIError(response.CodeStateUnavailable, "unknown credential outcome", nil)
	}
}

var _ SessionStore = (*RedisSessionStore)(nil)
