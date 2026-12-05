package dpop

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisReplay 是 DPoP jti 重放防护的生产实现：SETNX + TTL，
// 与 jkt 组合成键，超过 DPoP 证明时间窗后自动过期。
type RedisReplay struct {
	client *redis.Client
	ttl    time.Duration
}

var _ ReplayChecker = (*RedisReplay)(nil)

func NewRedisReplay(client *redis.Client, ttl time.Duration) (*RedisReplay, error) {
	if client == nil || ttl <= 0 {
		return nil, errors.New("dpop: redis client and positive TTL are required")
	}
	return &RedisReplay{client: client, ttl: ttl}, nil
}

func (r *RedisReplay) Accept(ctx context.Context, jkt, jti string, _ time.Time) (bool, error) {
	if r == nil || jkt == "" || jti == "" {
		return false, ErrInvalidProof
	}
	key := "dpop:jti:" + jkt + ":" + jti
	ok, err := r.client.SetNX(ctx, key, "1", r.ttl).Result()
	if err != nil {
		return false, err
	}
	return ok, nil
}
