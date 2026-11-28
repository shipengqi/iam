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

// RequireOrgPermission 在身份认证之后执行授权检查。
// resource 使用路由模板（c.FullPath()），避免把真实 ID 写进策略；action 为小写 HTTP method。
// 未注入 checker 时不做授权，保持既有路由行为；superadmin 直接放行。
func RequireOrgPermission(checker PermissionChecker) gin.HandlerFunc {
	return func(c *gin.Context) {
		if checker == nil {
			c.Next()
			return
		}
		tenantID, _ := domain.TenantIDFromContext(c.Request.Context())
		subject := c.GetString(CtxUserID)
		if tenantID == "" || subject == "" {
			forbid(c, "authentication context is missing")
			return
		}
		for _, role := range c.GetStringSlice(CtxRoles) {
			if role == RoleSuperAdmin {
				c.Next()
				return
			}
		}
		orgID := strings.TrimSpace(c.GetHeader("X-Org-ID"))
		if orgID == "" {
			orgID = c.Param("org_id")
		}
		if orgID == "" && strings.HasPrefix(c.FullPath(), "/api/v1/orgs/") {
			orgID = c.Param("id")
		}
		resource := c.FullPath()
		if resource == "" {
			forbid(c, "route template is unavailable")
			return
		}
		allowed, err := checker.CheckInOrg(c.Request.Context(), tenantID, subject, orgID, resource, strings.ToLower(c.Request.Method))
		if err != nil {
			slog.Warn("rbac check failed", "error", err, "tenant", tenantID, "user", subject, "org", orgID)
		}
		if err != nil || !allowed {
			forbid(c, "permission denied")
			return
		}
		if orgID != "" {
			c.Request = c.Request.WithContext(domain.WithOrg(c.Request.Context(), orgID))
		}
		c.Next()
	}
}

// AttributeChecker 由 rbac.Enforcer 实现（CheckWithAttributes 内部已包含 RBAC 判定）。
type AttributeChecker interface {
	CheckWithAttributes(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error)
}

// RequireABACPermission 在 RBAC 之上执行属性策略判定。
// 内置属性 user.id / tenant.id / org.id / request.* 由引擎按鉴权入参写入，不可伪造。
func RequireABACPermission(checker AttributeChecker) gin.HandlerFunc {
	return func(c *gin.Context) {
		if checker == nil {
			c.Next()
			return
		}
		tenantID, _ := domain.TenantIDFromContext(c.Request.Context())
		subject := c.GetString(CtxUserID)
		if tenantID == "" || subject == "" {
			forbid(c, "authentication context is missing")
			return
		}
		for _, role := range c.GetStringSlice(CtxRoles) {
			if role == RoleSuperAdmin {
				c.Next()
				return
			}
		}
		orgID := strings.TrimSpace(c.GetHeader("X-Org-ID"))
		if orgID == "" {
			orgID = c.Param("org_id")
		}
		if orgID == "" && strings.HasPrefix(c.FullPath(), "/api/v1/orgs/") {
			orgID = c.Param("id")
		}
		resource := c.FullPath()
		if resource == "" {
			forbid(c, "route template is unavailable")
			return
		}
		attrs := requestAttributes(c)
		allowed, err := checker.CheckWithAttributes(c.Request.Context(), tenantID, subject, orgID,
			resource, strings.ToLower(c.Request.Method), attrs)
		if err != nil {
			slog.Warn("abac check failed", "error", err, "tenant", tenantID, "user", subject, "org", orgID)
		}
		if err != nil || !allowed {
			forbid(c, "permission denied")
			return
		}
		if orgID != "" {
			c.Request = c.Request.WithContext(domain.WithOrg(c.Request.Context(), orgID))
		}
		c.Next()
	}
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

func forbid(c *gin.Context, message string) {
	c.Abort()
	response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, message, nil))
}
