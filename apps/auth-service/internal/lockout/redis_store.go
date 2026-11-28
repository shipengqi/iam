package lockout

import (
	"context"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisStore 用 Redis Hash 存储失败计数与锁定状态，支持多实例共享。
// key: iam:lockout:{key}，字段 failures / locked_until（Unix 秒）。
type RedisStore struct {
	rdb *redis.Client
	ttl time.Duration // 状态保留时长（应 ≥ 最大锁定时长）
}

func NewRedisStore(rdb *redis.Client, ttl time.Duration) *RedisStore {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &RedisStore{rdb: rdb, ttl: ttl}
}

func keyPrefix(key string) string { return "iam:lockout:" + key }

func (s *RedisStore) Get(ctx context.Context, key string) (Status, error) {
	k := keyPrefix(key)
	vals, err := s.rdb.HMGet(ctx, k, "failures", "locked_until").Result()
	if err != nil {
		return Status{}, err
	}
	var st Status
	if vals[0] != nil {
		if n, e := strconv.Atoi(vals[0].(string)); e == nil {
			st.Failures = n
		}
	}
	if vals[1] != nil {
		if ts, e := strconv.ParseInt(vals[1].(string), 10, 64); e == nil {
			u := time.Unix(ts, 0)
			st.LockedUntil = &u
		}
	}
	return st, nil
}

func (s *RedisStore) RecordFailure(ctx context.Context, key string, until time.Time) (int, error) {
	k := keyPrefix(key)
	pipe := s.rdb.TxPipeline()
	pipe.HIncrBy(ctx, k, "failures", 1)
	if !until.IsZero() {
		pipe.HSet(ctx, k, "locked_until", until.Unix())
	}
	pipe.Expire(ctx, k, s.ttl)
	_, err := pipe.Exec(ctx)
	if err != nil {
		return 0, err
	}
	val, err := s.rdb.HGet(ctx, k, "failures").Int()
	return val, err
}

func (s *RedisStore) Clear(ctx context.Context, key string) error {
	return s.rdb.Del(ctx, keyPrefix(key)).Err()
}

var _ Store = (*RedisStore)(nil)
