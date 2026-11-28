// Package cache 提供 L1（进程内）+ L2（Redis）双层缓存抽象。
// 策略/租户配置/品牌/JWKS 放 L1 并由 MQ 失效；Session/验证码等只走 L2。
package cache

import (
	"context"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// L1 是进程内只读快照缓存，命中时不产生网络开销。
type L1 interface {
	Get(key string) (string, bool)
	Set(key string, value string, ttl time.Duration)
	Delete(key string)
	Clear()
}

// Layered 组合 L1 与 Redis。
type Layered struct {
	l1    L1
	redis *redis.Client
}

func NewLayered(l1 L1, rdb *redis.Client) *Layered {
	return &Layered{l1: l1, redis: rdb}
}

// Get 先读 L1，未命中读 Redis 并回填 L1。
func (c *Layered) Get(ctx context.Context, key string) (string, error) {
	if v, ok := c.l1.Get(key); ok {
		return v, nil
	}
	v, err := c.redis.Get(ctx, key).Result()
	if err == redis.Nil {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	c.l1.Set(key, v, 30*time.Second)
	return v, nil
}

// Set 同时写两级缓存。
func (c *Layered) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	c.l1.Set(key, value, ttl)
	return c.redis.Set(ctx, key, value, ttl).Err()
}

// Invalidate 删除两级缓存，由 MQ 失效事件触发。
func (c *Layered) Invalidate(ctx context.Context, keys ...string) error {
	for _, k := range keys {
		c.l1.Delete(k)
	}
	if len(keys) == 0 {
		return nil
	}
	return c.redis.Del(ctx, keys...).Err()
}

// RedisOnly 用于有状态热数据（Session、验证码、限流），绕过 L1。
type RedisOnly struct{ redis *redis.Client }

func NewRedisOnly(rdb *redis.Client) *RedisOnly {
	return &RedisOnly{redis: rdb}
}

func (c *RedisOnly) Get(ctx context.Context, key string) (string, error) {
	v, err := c.redis.Get(ctx, key).Result()
	if err == redis.Nil {
		return "", nil
	}
	return v, err
}

func (c *RedisOnly) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return c.redis.Set(ctx, key, value, ttl).Err()
}

func (c *RedisOnly) Del(ctx context.Context, keys ...string) error {
	return c.redis.Del(ctx, keys...).Err()
}

// memoryL1 简单的并发安全 L1 实现，带过期时间。
type memoryL1 struct {
	mu    sync.RWMutex
	items map[string]memoryItem
}

type memoryItem struct {
	value     string
	expiresAt time.Time
}

func NewMemoryL1() L1 {
	return &memoryL1{items: make(map[string]memoryItem)}
}

func (c *memoryL1) Get(key string) (string, bool) {
	c.mu.RLock()
	item, ok := c.items[key]
	c.mu.RUnlock()
	if !ok || time.Now().After(item.expiresAt) {
		if ok {
			c.mu.Lock()
			delete(c.items, key)
			c.mu.Unlock()
		}
		return "", false
	}
	return item.value, true
}

func (c *memoryL1) Set(key, value string, ttl time.Duration) {
	c.mu.Lock()
	c.items[key] = memoryItem{value: value, expiresAt: time.Now().Add(ttl)}
	c.mu.Unlock()
}

func (c *memoryL1) Delete(key string) {
	c.mu.Lock()
	delete(c.items, key)
	c.mu.Unlock()
}

func (c *memoryL1) Clear() {
	c.mu.Lock()
	c.items = make(map[string]memoryItem)
	c.mu.Unlock()
}
