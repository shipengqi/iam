// 资源端 JWT 校验中间件（标准 net/http）。
//
// 设计边界：中间件只做三件事——取 Bearer token、调用 Decider、按决策 fail-closed。
// 它不解析 JWT、不查本地策略、不缓存结论；决策语义（认证失败 / 策略拒绝 /
// 系统不可用）全部来自 Decider，避免资源端持有第二份真相。
package sdk

import (
	"context"
	"net"
	"net/http"
	"strings"
)

type decisionContextKey struct{}

// DecisionFromContext 取回中间件注入的判定结果。
// 仅当请求经过 Require 且决策允许时存在；未经过中间件返回 ok=false。
func DecisionFromContext(ctx context.Context) (Decision, bool) {
	d, ok := ctx.Value(decisionContextKey{}).(Decision)
	return d, ok
}

// ResourceFunc 从请求派生路由模板（如 /api/v1/orders/:id）。
// 默认取 http.Request.Pattern（Go 1.22+ ServeMux 的注册模板）；老路由可自行传入。
// 传实际路径（/api/v1/orders/42）会导致策略模板不匹配，调用方负责提供模板。
type ResourceFunc func(*http.Request) string

// AttrsFunc 从请求派生 ABAC 属性。内置属性（user.id / tenant.id / org.id /
// request.resource / request.action）由服务端强制覆盖，这里只补环境属性。
type AttrsFunc func(*http.Request) map[string]string

// Require 返回标准 net/http 中间件：未认证或决策不允许时直接拒绝，不调用 next。
//
// 拒绝语义：
//   - 无 Bearer / 认证失败（ErrorCode 非空）→ 401
//   - 策略拒绝（Allowed=false）→ 403
//   - 无法取得可信结论（Decider 返回 error）→ 503，不放行
//
// 注入：允许时把 Decision 放入 request context，可用 DecisionFromContext 取回。
func Require(decider Decider, action string, resource ResourceFunc, attrs AttrsFunc) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if next == nil {
				http.Error(w, "no handler", http.StatusInternalServerError)
				return
			}
			token, ok := bearerToken(r)
			if !ok {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "missing bearer token", http.StatusUnauthorized)
				return
			}
			res := ""
			if resource != nil {
				res = resource(r)
			}
			if res == "" {
				res = PatternResource(r)
			}
			if res == "" {
				res = r.URL.Path
			}
			act := action
			if act == "" {
				act = strings.ToLower(r.Method)
			}
			var extra map[string]string
			if attrs != nil {
				extra = attrs(r)
			}
			decision, err := decider.Decide(r.Context(), IntrospectInput{
				Token: token, Resource: res, Action: act, Attrs: extra,
			})
			if err != nil {
				// 决策不可得时 fail-closed：不降级、不放行。
				http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
				return
			}
			if decision.ErrorCode != "" {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "invalid token", http.StatusUnauthorized)
				return
			}
			if !decision.Allowed {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), decisionContextKey{}, decision)))
		})
	}
}

// PatternResource 把 Go 1.22 ServeMux 的注册模板转成 IAM 资源模板：
// "GET /api/v1/orders/{id}" → "/api/v1/orders/:id"，"{$}" 结尾标记去掉。
// 这不是从 URL 猜模板——只有 ServeMux 明确注册的模板才会被使用。
func PatternResource(r *http.Request) string {
	pattern := strings.TrimSpace(r.Pattern)
	if pattern == "" {
		return ""
	}
	// 形如 "[METHOD ][HOST]/PATH"，URL 段总是以 / 开头。
	for _, field := range strings.Fields(pattern) {
		if strings.HasPrefix(field, "/") {
			pattern = field
			break
		}
	}
	pattern = strings.TrimSuffix(pattern, "{$}")
	replacer := strings.NewReplacer("{", ":", "}", "")
	return replacer.Replace(pattern)
}

// DefaultAttrs 派生服务端不覆盖的环境属性：request.path 与 remote IP。
// 不含 token——属性会进入策略求值上下文，令牌不得外泄。
func DefaultAttrs(r *http.Request) map[string]string {
	remote := r.RemoteAddr
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	return map[string]string{"request.path": r.URL.Path, "env.remote_ip": remote}
}

// bearerToken 只接受 Authorization: Bearer <token>，忽略其他 scheme。
func bearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}
