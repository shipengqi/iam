package federation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	saml "github.com/crewjam/saml"
	"github.com/redis/go-redis/v9"
)

// RedisReplayCache 实现 crewjam/saml 的 AssertionReplayCache：SETNX + TTL 原子
// 记录已接受的 Assertion / LogoutRequest / Artifact ID。多副本共享同一 Redis，
// 任一副本接受过的消息不会被其他副本再次接受。
type RedisReplayCache struct {
	rdb *redis.Client
}

func NewRedisReplayCache(rdb *redis.Client) *RedisReplayCache {
	return &RedisReplayCache{rdb: rdb}
}

func replayKey(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "iam:saml:replay:" + hex.EncodeToString(sum[:])
}

// Consume 原子记录 assertionID 直到 expiresAt；重复返回 saml.ErrAssertionReplayed。
// 存储不可用返回普通错误（调用方按失败拒绝消息），绝不降级为放行。
func (c *RedisReplayCache) Consume(assertionID string, expiresAt time.Time) error {
	if c == nil || c.rdb == nil {
		return errors.New("federation: SAML replay cache not configured")
	}
	ttl := time.Until(expiresAt)
	if ttl <= 0 {
		return errors.New("federation: SAML message replay window already expired")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ok, err := c.rdb.SetNX(ctx, replayKey(assertionID), "1", ttl).Result()
	if err != nil {
		return err
	}
	if !ok {
		return saml.ErrAssertionReplayed
	}
	return nil
}

// MemoryReplayCache 是进程内实现，仅供测试与本地装配。
type MemoryReplayCache struct {
	mu      sync.Mutex
	expires map[string]time.Time
}

func NewMemoryReplayCache() *MemoryReplayCache {
	return &MemoryReplayCache{expires: map[string]time.Time{}}
}

func (c *MemoryReplayCache) Consume(assertionID string, expiresAt time.Time) error {
	if c == nil {
		return errors.New("federation: SAML replay cache not configured")
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, expiry := range c.expires {
		if !now.Before(expiry) {
			delete(c.expires, id)
		}
	}
	if expiry, exists := c.expires[assertionID]; exists && now.Before(expiry) {
		return saml.ErrAssertionReplayed
	}
	if !now.Before(expiresAt) {
		return errors.New("federation: SAML message replay window already expired")
	}
	c.expires[assertionID] = expiresAt
	return nil
}

var (
	_ saml.AssertionReplayCache = (*RedisReplayCache)(nil)
	_ saml.AssertionReplayCache = (*MemoryReplayCache)(nil)
)
