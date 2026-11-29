package auth

import (
	"context"
	"log/slog"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// PermissionChecker 由 rbac.Enforcer 实现；只依赖组织维度检查，便于单测注入。
type PermissionChecker interface {
	CheckInOrg(ctx context.Context, tenantID, subject, orgID, resource, action string) (bool, error)
}

// ctxTokenKey 是 request context 中存放已验签 token 的私有键。
type ctxTokenKey struct{}

// WithToken 把已验签 token 注入 request context，供远程 checker 调用 Authorize。
func WithToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, ctxTokenKey{}, token)
}

// TokenFromContext 供远程 checker 取回 token；取不到时 fail-closed。
func TokenFromContext(ctx context.Context) string {
	token, _ := ctx.Value(ctxTokenKey{}).(string)
	return token
}

// AttributeChecker 由 rbac.Enforcer 实现（CheckWithAttributes 内部已包含 RBAC 判定）。
type AttributeChecker interface {
	CheckWithAttributes(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error)
}

// AuthorizationIntent 声明路由需要的授权维度；RequireAuthorization 据此选择判定方法。
// 它只表达「要哪一维」，不表达顺序与失败收敛——那些由唯一编排持有。
type AuthorizationIntent int

const (
	// IntentOrgOnly 仅组织维度：调用 CheckInOrg。
	IntentOrgOnly AuthorizationIntent = iota
	// IntentAttributes 组织维度 + 属性策略：调用 CheckWithAttributes。
	IntentAttributes
)

// Authorizer 是统一编排需要的 checker 形状；*rbac.Enforcer 同时满足两种意图。
type Authorizer interface {
	PermissionChecker
	AttributeChecker
}

// RequireAuthorization 是授权编排的唯一入口：按 intent 在单份编排内分流，
// 组织解析、superadmin 放行、fail-closed 与 WithOrg 注入都只有一份实现。
// 生产接线只需注册这一个中间件（见 main.go），不要同时挂 RequireOrgPermission
// 与 RequireABACPermission，否则 checker 会被调用两次。
func RequireAuthorization(checker Authorizer, intent AuthorizationIntent) gin.HandlerFunc {
	if intent == IntentOrgOnly {
		return RequireOrgPermission(checker)
	}
	// 未知 intent 一律按属性维度处理：多判不放过，失败方向安全。
	return RequireABACPermission(checker)
}

// RequireOrgPermission 执行组织维度授权。
// resource 使用路由模板（c.FullPath()），避免把真实 ID 写进策略；action 为小写 HTTP method。
// 未注入 checker 时不做授权，保持既有路由行为；superadmin 直接放行。
func RequireOrgPermission(checker PermissionChecker) gin.HandlerFunc {
	if checker == nil {
		return passThrough()
	}
	return authorize("rbac", func(c *gin.Context, req authorizationRequest) (bool, error) {
		return checker.CheckInOrg(c.Request.Context(), req.tenantID, req.subject, req.orgID, req.resource, req.action)
	})
}

// RequireABACPermission 在组织维度之上执行属性策略判定。
// 内置属性 user.id / tenant.id / org.id / request.* 由引擎按鉴权入参写入，不可伪造。
func RequireABACPermission(checker AttributeChecker) gin.HandlerFunc {
	if checker == nil {
		return passThrough()
	}
	return authorize("abac", func(c *gin.Context, req authorizationRequest) (bool, error) {
		return checker.CheckWithAttributes(c.Request.Context(), req.tenantID, req.subject, req.orgID,
			req.resource, req.action, requestAttributes(c))
	})
}

// authorizationRequest 是编排解析出的判定入参，两种意图共享同一份解析结果。
type authorizationRequest struct {
	tenantID string
	subject  string
	orgID    string
	resource string
	action   string
}

// authorize 是唯一的授权编排：上下文校验 → superadmin → 入参解析 → checker 判定 → 失败收敛。
// decide 是唯一的意图差异点（组织维度 / 属性维度各一行）。
func authorize(kind string, decide func(*gin.Context, authorizationRequest) (bool, error)) gin.HandlerFunc {
	return func(c *gin.Context) {
		tenantID, _ := domain.TenantIDFromContext(c.Request.Context())
		subject := c.GetString(CtxUserID)
		if tenantID == "" || subject == "" {
			forbid(c, "authentication context is missing")
			return
		}
		if isSuperAdmin(c) {
			c.Next()
			return
		}
		resource := c.FullPath()
		if resource == "" {
			forbid(c, "route template is unavailable")
			return
		}
		req := authorizationRequest{
			tenantID: tenantID,
			subject:  subject,
			orgID:    requestOrgID(c),
			resource: resource,
			action:   strings.ToLower(c.Request.Method),
		}
		// 把已验签 token 注入 request context：远程 checker 用它调用 auth-service
		// Authorize（身份由 auth-service 从 token 解析，admin 不伪造 subject）。
		if token := c.GetString(CtxToken); token != "" {
			c.Request = c.Request.WithContext(WithToken(c.Request.Context(), token))
		}
		allowed, err := decide(c, req)
		if err != nil {
			slog.Warn(kind+" check failed", "error", err, "tenant", tenantID, "user", subject, "org", req.orgID)
		}
		if err != nil || !allowed {
			forbid(c, "permission denied")
			return
		}
		if req.orgID != "" {
			c.Request = c.Request.WithContext(domain.WithOrg(c.Request.Context(), req.orgID))
		}
		c.Next()
	}
}

// requestOrgID 的优先级在编排内只定义一次：显式头 → :org_id → /api/v1/orgs/:id。
func requestOrgID(c *gin.Context) string {
	if orgID := strings.TrimSpace(c.GetHeader("X-Org-ID")); orgID != "" {
		return orgID
	}
	if orgID := c.Param("org_id"); orgID != "" {
		return orgID
	}
	if strings.HasPrefix(c.FullPath(), "/api/v1/orgs/") {
		return c.Param("id")
	}
	return ""
}

func isSuperAdmin(c *gin.Context) bool {
	for _, role := range c.GetStringSlice(CtxRoles) {
		if role == RoleSuperAdmin {
			return true
		}
	}
	return false
}

// requestAttributes 把请求上下文映射为 ABAC 可用属性；客户端头仅作为普通属性，
// 不能覆盖引擎注入的 user.id / tenant.id 等内置属性。
func requestAttributes(c *gin.Context) map[string]any {
	attrs := map[string]any{
		"request.path":      c.Request.URL.Path,
		"request.method":    strings.ToLower(c.Request.Method),
		"env.remote_ip":     c.ClientIP(),
		"resource.owner_id": strings.TrimSpace(c.GetHeader("X-Resource-Owner")),
		"headers":           map[string]any{},
	}
	headers := attrs["headers"].(map[string]any)
	for key, values := range c.Request.Header {
		name := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
		if len(values) > 0 {
			headers[name] = values[0]
		}
	}
	return attrs
}

func passThrough() gin.HandlerFunc {
	return func(c *gin.Context) { c.Next() }
}

func forbid(c *gin.Context, message string) {
	c.Abort()
	response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, message, nil))
}
