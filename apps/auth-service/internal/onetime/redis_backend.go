package onetime

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisBackend 是生产后端：用 Redis 6.2+ 的 GETDEL 实现原子「取回并删除」。
type RedisBackend struct {
	rdb *redis.Client
}

// NewRedisBackend 构造 Redis 后端；rdb 为 nil 时所有操作 fail-closed 返回错误。
func NewRedisBackend(rdb *redis.Client) *RedisBackend { return &RedisBackend{rdb: rdb} }

// Set 写入原始字节并设置 TTL。
func (b *RedisBackend) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if b == nil || b.rdb == nil {
		return errors.New("onetime: redis backend not configured")
	}
	if key == "" {
		return errors.New("onetime: empty key")
	}
	if ttl <= 0 {
		return errors.New("onetime: non-positive ttl")
	}
	return b.rdb.Set(ctx, key, value, ttl).Err()
}

// GetDel 原子取回并删除；redis.Nil 明确映射为 found=false, err=nil。
func (b *RedisBackend) GetDel(ctx context.Context, key string) ([]byte, bool, error) {
	if b == nil || b.rdb == nil {
		return nil, false, errors.New("onetime: redis backend not configured")
	}
	if key == "" {
		return nil, false, errors.New("onetime: empty key")
	}
	raw, err := b.rdb.GetDel(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("onetime: redis getdel: %w", err)
	}
	return raw, true, nil
}

var _ Backend = (*RedisBackend)(nil)

// Del 无条件删除 key（已不存在视为成功）。
func (b *RedisBackend) Del(ctx context.Context, key string) error {
	if b == nil || b.rdb == nil {
		return errors.New("onetime: redis backend not configured")
	}
	if key == "" {
		return errors.New("onetime: empty key")
	}
	return b.rdb.Del(ctx, key).Err()
}

func (b *RedisBackend) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if b == nil || b.rdb == nil {
		return nil, false, errors.New("onetime: redis backend not configured")
	}
	raw, err := b.rdb.Get(ctx, key).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}
