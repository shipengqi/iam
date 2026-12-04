package accountrecovery

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
	"unicode"

	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Throttle 是恢复流程内部的限流 seam。生产由 ratelimit.Limiter 实现；
// 归一化后的 identifier 与 tenantID 都在这里计数，handler 不接触这些规则。
type Throttle interface {
	Allow(ctx context.Context, scope, identity string) (bool, error)
}

// 模块内两级限流；IP 级由路由中间件负责。与 ratelimit.DefaultPolicies 的
// scope 字符串共用同一契约，避免装配时写错名字而静默放行。
const (
	ScopeIdentifier = "recovery_identifier"
	ScopeTenant     = "recovery_tenant"
)

// DecoyTTL 是不可达账号所写一次性令牌的有效期。它只用于抹平存储路径，
// 没有任何渠道能拿到明文令牌。
const DecoyTTL = time.Minute

// normalizeIdentifier 去除大小写与空格差异，防止同一账号通过变形绕过限流。
func normalizeIdentifier(identifier string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, strings.ToLower(strings.TrimSpace(identifier)))
}

// decoyUserID 为不可达账号派生稳定的合成用户 ID：相同 identifier 会复用
// latest 槽位，不会无限增长；摘要本身不含邮箱/手机号明文。
func decoyUserID(tenantID, identifier string) string {
	sum := sha256.Sum256([]byte(tenantID + "\x00" + identifier))
	return "decoy_" + hex.EncodeToString(sum[:16])
}

// throttleRequest 对 identifier 和租户独立计数。任一存储故障都 fail-closed，
// 且错误与账号是否存在无关，公开响应不会泄露账号状态。
func (s *Service) throttleRequest(ctx context.Context, tenantID, identifier string) error {
	if s.throttle == nil {
		return response.NewAPIError(response.CodeStateUnavailable, "rate limiter not configured", nil)
	}
	for _, check := range []struct{ scope, identity string }{
		{ScopeIdentifier, identifier},
		{ScopeTenant, tenantID},
	} {
		allowed, err := s.throttle.Allow(ctx, check.scope, check.identity)
		if err != nil {
			return response.NewAPIError(response.CodeStateUnavailable,
				"rate limiter unavailable", map[string]any{"scope": check.scope})
		}
		if !allowed {
			return response.NewAPIError(response.CodeTooManyRequests,
				"rate limit exceeded", map[string]any{"scope": check.scope})
		}
	}
	return nil
}
