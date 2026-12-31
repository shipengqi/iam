// Package ratelimit 提供基于 Redis 的固定窗口限流（登录/验证码/token 等敏感端点）。
// 计数器存 Redis（§0 存储分层），多实例共享，auth-service 保持无持久状态。
package ratelimit

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/redis/go-redis/v9"
)

// Policy 是单个端点的限流策略。
type Policy struct {
	Limit  int           // 窗口内最大请求数；<=0 表示不启用
	Window time.Duration // 窗口长度
}

// ScopeMFAStepUp 是 step-up 动态码的 per-user 尝试额度 scope。
//
// 它与路由级 IP 限流互补而不是重复：IP 限流挡不住「已持有密码会话的攻击者
// 换 IP、换会话继续猜 6 位码」，这里的 identity 是 tenantID:userID，同一账号
// 在所有实例、所有会话间共享同一份额度。额度在验证之前扣减，因此它限制的是
// 「尝试次数」而不是「失败次数」——耗尽后正确码也会被拒绝，直到窗口自然翻篇。
const ScopeMFAStepUp = "mfa_stepup"

// ScopeWebAuthnRegister 是 Passkey 自助注册 begin/finish 的路由级 IP 预算 scope。
// 它与 login 窗口相互独立：注册是已登录态的高敏凭据变更，不能被登录预算耗尽连带拒绝，
// 也不能借登录入口的额度绕过。
const ScopeWebAuthnRegister = "webauthn_register"

// DefaultPolicies 是敏感端点的默认策略（可被环境变量覆盖）。
var DefaultPolicies = map[string]Policy{
	"login":               {Limit: 10, Window: time.Minute},
	"register":            {Limit: 5, Window: time.Minute},
	"captcha":             {Limit: 30, Window: time.Minute},
	"token":               {Limit: 60, Window: time.Minute},
	"reset":               {Limit: 5, Window: time.Minute},
	"recovery_ip":         {Limit: 5, Window: 15 * time.Minute},
	"recovery_identifier": {Limit: 3, Window: 15 * time.Minute},
	"recovery_tenant":     {Limit: 60, Window: 15 * time.Minute},
	"email_verify":        {Limit: 10, Window: 15 * time.Minute},
	ScopeMFAStepUp:        {Limit: 10, Window: 15 * time.Minute},
	ScopeWebAuthnRegister: {Limit: 10, Window: 15 * time.Minute},
}

// incrWindow 原子完成「INCR + 首次 PEXPIRE」。Lua 保证计数与 TTL 不会被并发请求交叉改写，
// 也不依赖 Redis 7 的 EXPIRE NX 语法。
var incrWindow = redis.NewScript(`
local current = redis.call("INCR", KEYS[1])
if current == 1 then
  redis.call("PEXPIRE", KEYS[1], ARGV[1])
end
return current
`)

// Limiter 用 Redis INCR + 首次 PEXPIRE 实现固定窗口计数：TTL 只在窗口首次建立时设置。
type Limiter struct {
	rdb      *redis.Client
	policies map[string]Policy
	prefix   string
	// noop 仅供不经过 HTTP 路由的单元测试使用；生产必须用 New 装配真实 Redis。
	noop bool
}

func New(rdb *redis.Client, policies map[string]Policy) *Limiter {
	if policies == nil {
		policies = DefaultPolicies
	}
	return &Limiter{rdb: rdb, policies: policies, prefix: "iam:ratelimit:"}
}

// NewNoop 构造测试专用放行 limiter。它不能用于生产：生产入口必须传入 New 的实例，
// 让限流中间件在路由注册前捕获到真实依赖。
func NewNoop() *Limiter {
	return &Limiter{policies: DefaultPolicies, prefix: "iam:ratelimit:", noop: true}
}

// Allow 检查指定 key 在窗口内是否还允许请求。
func (l *Limiter) Allow(ctx context.Context, scope, identity string) (bool, error) {
	if l == nil {
		return false, fmt.Errorf("ratelimit: limiter not configured")
	}
	policy, ok := l.policies[scope]
	if !ok {
		return false, fmt.Errorf("ratelimit: unknown scope %q", scope)
	}
	if l.noop || policy.Limit <= 0 {
		return true, nil
	}
	if l.rdb == nil {
		return false, fmt.Errorf("ratelimit: redis not configured")
	}
	key := l.prefix + scope + ":" + identity
	windowMS := policy.Window.Milliseconds()
	if windowMS <= 0 {
		windowMS = 1
	}
	// 无条件 EXPIRE 会让持续请求不断续期，计数器永不翻篇，高频用户被永久限流。
	current, err := incrWindow.Run(ctx, l.rdb, []string{key}, strconv.FormatInt(windowMS, 10)).Int()
	if err != nil {
		return false, err
	}
	return int64(current) <= int64(policy.Limit), nil
}

// Middleware 按 scope 对请求限流，identity 用客户端 IP（可由网关注入的 X-Forwarded-For 首段）。
func (l *Limiter) Middleware(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if l != nil && l.noop {
			c.Next()
			return
		}
		identity := c.ClientIP()
		allowed, err := l.Allow(c.Request.Context(), scope, identity)
		if err != nil {
			// Redis 故障 fail-closed：敏感端点宁可拒绝也不放行洪峰。
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
				"rate limiter unavailable", map[string]any{"scope": scope}))
			c.Abort()
			return
		}
		if !allowed {
			response.Fail(c.Writer, response.NewAPIError(response.CodeTooManyRequests,
				"rate limit exceeded", map[string]any{"scope": scope}))
			c.Abort()
			return
		}
		c.Next()
	}
}
