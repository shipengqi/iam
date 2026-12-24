package federation

import (
	"context"
	"sync"
	"time"

	"github.com/iam-platform/iam/packages/go/sdk"
	"golang.org/x/sync/singleflight"
)

// oidcDiscoveryTTL 是 discovery 结果在进程内的复用窗口。
//
// 缓存的是端点文档，不是信任材料：ID Token 的签名仍按 SDK 自己的 JWKS 策略
// 校验，缩短窗口只会增加 discovery 次数，不会放宽任何校验。
const oidcDiscoveryTTL = 5 * time.Minute

// maxOIDCDiscoveryEntries 给缓存一个上限：IdP 配置由租户写入，条数随租户增长，
// 无上限的 map 等于一个慢速内存泄漏。
const maxOIDCDiscoveryEntries = 256

type oidcDiscoveryEntry struct {
	client  *sdk.Client
	expires time.Time
}

// oidcDiscoveryCache 让同一份 IdP 配置在 TTL 内只做一次 discovery。
//
// 旧实现每次 Begin/Authenticate 都调 sdk.New：一次登录要打两遍 well-known
// （zitadel 的 Discover 一遍、补 PAR 端点一遍），IdP 一抖动登录就被拖死，
// 而且这是每请求一次的外部依赖放大。
type oidcDiscoveryCache struct {
	ttl       time.Duration
	now       func() time.Time
	newClient func(context.Context, sdk.Config) (*sdk.Client, error)

	mu      sync.Mutex
	entries map[string]oidcDiscoveryEntry
	group   singleflight.Group
}

func newOIDCDiscoveryCache(ttl time.Duration) *oidcDiscoveryCache {
	return &oidcDiscoveryCache{
		ttl: ttl, now: time.Now, newClient: sdk.New,
		entries: make(map[string]oidcDiscoveryEntry),
	}
}

// oidcCacheKey 把影响 discovery 与后续换码的配置全部纳入：redirect_uri 不同
// 意味着换码请求体不同，不能共用同一个客户端。
func oidcCacheKey(cfg sdk.Config) string {
	return cfg.Issuer + "\x00" + cfg.ClientID + "\x00" + cfg.ClientSecret + "\x00" + cfg.RedirectURI
}

func (c *oidcDiscoveryCache) get(key string) (*sdk.Client, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok || !c.now().Before(entry.expires) {
		return nil, false
	}
	return entry.client, true
}

func (c *oidcDiscoveryCache) put(key string, client *sdk.Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxOIDCDiscoveryEntries {
		c.evictLocked()
	}
	c.entries[key] = oidcDiscoveryEntry{client: client, expires: c.now().Add(c.ttl)}
}

// evictLocked 先清过期项，仍然满才丢任意一项：缓存只负责加速，丢掉一项的
// 代价是一次 discovery，不影响正确性。
func (c *oidcDiscoveryCache) evictLocked() {
	now := c.now()
	for key, entry := range c.entries {
		if !now.Before(entry.expires) {
			delete(c.entries, key)
		}
	}
	for key := range c.entries {
		if len(c.entries) < maxOIDCDiscoveryEntries {
			return
		}
		delete(c.entries, key)
	}
}

func (c *oidcDiscoveryCache) client(ctx context.Context, cfg sdk.Config) (*sdk.Client, error) {
	key := oidcCacheKey(cfg)
	if client, ok := c.get(key); ok {
		return client, nil
	}
	// 同一个 IdP 的并发首次登录只应触发一次 discovery：其余请求等这一次的
	// 结果，而不是各打一遍 well-known。discovery 使用脱离单个请求取消信号的
	// 有界上下文，避免首个调用方断开连接把同组等待的其它请求一并 cancel。
	ch := c.group.DoChan(key, func() (any, error) {
		if client, ok := c.get(key); ok {
			return client, nil
		}
		discCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), federationHTTPTimeout)
		defer cancel()
		client, err := c.newClient(discCtx, cfg)
		if err != nil {
			return nil, err
		}
		c.put(key, client)
		return client, nil
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(*sdk.Client), nil
	}
}
