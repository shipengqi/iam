// Package cache 提供 L1（进程内）+ L2（Redis）双层缓存抽象。
// 策略/租户配置/品牌/JWKS 放 L1 并由 MQ 失效；Session/验证码等只走 L2。
package cache

import (
	"container/list"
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

// defaultL1TTL 是 Redis 未设置过期或 TTL 较长时 L1 回填的默认上限。
const defaultL1TTL = 30 * time.Second

// redisOps 是 Layered 需要的最小 Redis 命令面，便于单测注入确定性实现。
type redisOps interface {
	Get(ctx context.Context, key string) (string, error)
	PTTL(ctx context.Context, key string) (time.Duration, error)
	Set(ctx context.Context, key, value string, ttl time.Duration) error
	Del(ctx context.Context, keys ...string) error
}

type redisClientOps struct{ client *redis.Client }

func (o redisClientOps) Get(ctx context.Context, key string) (string, error) {
	return o.client.Get(ctx, key).Result()
}

func (o redisClientOps) PTTL(ctx context.Context, key string) (time.Duration, error) {
	return o.client.PTTL(ctx, key).Result()
}

func (o redisClientOps) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	return o.client.Set(ctx, key, value, ttl).Err()
}

func (o redisClientOps) Del(ctx context.Context, keys ...string) error {
	return o.client.Del(ctx, keys...).Err()
}

// Layered 组合 L1 与 Redis。
type Layered struct {
	l1    L1
	redis redisOps
}

func NewLayered(l1 L1, rdb *redis.Client) *Layered {
	return &Layered{l1: l1, redis: redisClientOps{client: rdb}}
}

// Get 先读 L1，未命中读 Redis 并回填 L1。回填 TTL 取 Redis 剩余 PTTL 与默认
// 上限的较小值，避免 L1 在 Redis 已过期后继续返回旧值。
func (c *Layered) Get(ctx context.Context, key string) (string, error) {
	if v, ok := c.l1.Get(key); ok {
		return v, nil
	}
	v, err := c.redis.Get(ctx, key)
	if err == redis.Nil {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	pttl, err := c.redis.PTTL(ctx, key)
	if err != nil {
		return v, nil
	}
	if ttl := l1BackfillTTL(pttl); ttl > 0 {
		c.l1.Set(key, v, ttl)
	}
	return v, nil
}

// l1BackfillTTL 把 Redis PTTL 换算为 L1 TTL：无过期（-1ms）用默认上限；
// 键已消失（-2ms）或其他非正值不回填；有剩余 TTL 时取剩余值与默认上限的较小值。
func l1BackfillTTL(pttl time.Duration) time.Duration {
	if pttl <= 0 {
		if pttl == -time.Millisecond {
			return defaultL1TTL
		}
		return 0
	}
	if pttl < defaultL1TTL {
		return pttl
	}
	return defaultL1TTL
}

// Set 同时写两级缓存：先写 Redis，成功后再更新 L1，避免 Redis 写失败时
// L1 留下未持久化的值。
func (c *Layered) Set(ctx context.Context, key, value string, ttl time.Duration) error {
	if err := c.redis.Set(ctx, key, value, ttl); err != nil {
		return err
	}
	c.l1.Set(key, value, ttl)
	return nil
}

// Invalidate 删除两级缓存，由 MQ 失效事件触发。
func (c *Layered) Invalidate(ctx context.Context, keys ...string) error {
	for _, k := range keys {
		c.l1.Delete(k)
	}
	if len(keys) == 0 {
		return nil
	}
	return c.redis.Del(ctx, keys...)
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

const defaultMemoryL1MaxEntries = 4096

// memoryL1 容量有界的并发安全 L1 实现，按访问顺序淘汰并惰性清理过期项。
type memoryL1 struct {
	mu    sync.RWMutex
	items map[string]memoryItem
	elems map[string]*list.Element
	order *list.List // front = 最近访问；元素值为 key
	max   int
}

type memoryItem struct {
	value     string
	expiresAt time.Time
}

func NewMemoryL1() L1 {
	return NewMemoryL1WithLimit(defaultMemoryL1MaxEntries)
}

// NewMemoryL1WithLimit 构造最多保留 max 个未过期条目的 L1；max <= 0 使用默认值。
func NewMemoryL1WithLimit(max int) L1 {
	if max <= 0 {
		max = defaultMemoryL1MaxEntries
	}
	return &memoryL1{
		items: make(map[string]memoryItem),
		elems: make(map[string]*list.Element),
		order: list.New(),
		max:   max,
	}
}

func (c *memoryL1) removeElemLocked(elem *list.Element) {
	key := elem.Value.(string)
	c.order.Remove(elem)
	delete(c.elems, key)
	delete(c.items, key)
}

func (c *memoryL1) Get(key string) (string, bool) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, ok := c.elems[key]
	if !ok {
		return "", false
	}
	item, ok := c.items[key]
	if !ok || !now.Before(item.expiresAt) {
		// 过期项在写锁内重新确认后删除，避免删掉并发写入的新值。
		c.removeElemLocked(elem)
		return "", false
	}
	c.order.MoveToFront(elem)
	return item.value, true
}

func (c *memoryL1) Set(key, value string, ttl time.Duration) {
	now := time.Now()
	expiresAt := now.Add(ttl)
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.elems[key]; ok {
		c.items[key] = memoryItem{value: value, expiresAt: expiresAt}
		c.order.MoveToFront(elem)
		return
	}
	for len(c.elems) >= c.max {
		back := c.order.Back()
		if back == nil {
			break
		}
		c.removeElemLocked(back)
	}
	elem := c.order.PushFront(key)
	c.elems[key] = elem
	c.items[key] = memoryItem{value: value, expiresAt: expiresAt}
}

func (c *memoryL1) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.elems[key]; ok {
		c.removeElemLocked(elem)
	}
}

func (c *memoryL1) Clear() {
	c.mu.Lock()
	c.items = make(map[string]memoryItem)
	c.elems = make(map[string]*list.Element)
	c.order.Init()
	c.mu.Unlock()
}
