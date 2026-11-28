package captcha

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisStore 用 Redis 存储验证码，支持多实例共享。
// key: iam:{tenant}:captcha:{id} → answer，带 TTL 自动过期。
type RedisStore struct {
	rdb *redis.Client
}

func NewRedisStore(rdb *redis.Client) *RedisStore {
	return &RedisStore{rdb: rdb}
}

func (s *RedisStore) Save(ctx context.Context, id, answer string, ttl time.Duration) error {
	return s.rdb.Set(ctx, "iam:captcha:"+id, answer, ttl).Err()
}

// Verify 用 GETDEL 保证一次性消费的原子性（Redis 6.2+）。
func (s *RedisStore) Verify(ctx context.Context, id, answer string) (bool, error) {
	val, err := s.rdb.GetDel(ctx, "iam:captcha:"+id).Result()
	if err == redis.Nil {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return stringsEqualFold(val, answer), nil
}

func (s *RedisStore) VerifyWithValue(ctx context.Context, id string) (string, error) {
	val, err := s.rdb.GetDel(ctx, "iam:captcha:"+id).Result()
	if err == redis.Nil {
		return "", nil
	}
	return val, err
}

func stringsEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' { ca += 32 }
		if cb >= 'A' && cb <= 'Z' { cb += 32 }
		if ca != cb { return false }
	}
	return true
}

var _ Store = (*RedisStore)(nil)
