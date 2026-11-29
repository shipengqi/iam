// Package auth 提供管理面鉴权中间件：通过 gRPC 调用 auth-service 做权威校验。
// 管理面不得直接读取 auth-service 的 token/session/user 表。
package auth

import (
	"context"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/domain"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"google.golang.org/grpc"
)

// 注入到 gin.Context 的键，供 handler / 审计日志使用。
const (
	CtxUserID        = "auth_user_id"
	// CtxToken 保存已验签的原始 Bearer token，供下游 Authorize 调用复用——
	// 身份仍由 auth-service 从 token 解析，admin 不从中提取身份做判定。
	CtxToken         = "auth_token"
	CtxRoles         = "auth_roles"
	CtxPolicyVersion = "auth_policy_version"
	CtxErrorCode     = "auth_error_code"

	// RoleSuperAdmin 是平台级租户管理端点要求的最高角色。
	RoleSuperAdmin = "superadmin"
)

const defaultTimeout = 2 * time.Second

// TokenValidator 与 authpb.AuthServiceClient 签名一致，便于单测注入桩。
type TokenValidator interface {
	ValidateToken(ctx context.Context, in *authpb.ValidateTokenRequest, opts ...grpc.CallOption) (*authpb.ValidateTokenResponse, error)
}

// Middleware 持有 gRPC 客户端并处理鉴权。
type Middleware struct {
	validator TokenValidator
	timeout   time.Duration
}

func New(validator TokenValidator) *Middleware {
	return &Middleware{validator: validator, timeout: defaultTimeout}
}

func (m *Middleware) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := bearerToken(c.GetHeader("Authorization"))
		if token == "" {
			failUnauthorized(c, "TOKEN_MISSING", "authorization token is required")
			return
		}
		if m.validator == nil {
			failUnauthorized(c, "AUTH_UNAVAILABLE", "token validator is not configured")
			return
		}

		ctx, cancel := context.WithTimeout(c.Request.Context(), m.timeout)
		defer cancel()
		// 不信任客户端传入的 X-Tenant-ID：token 中的 tid 才是权威租户来源。
		resp, err := m.validator.ValidateToken(ctx, &authpb.ValidateTokenRequest{Token: token})
		if err != nil {
			failUnauthorized(c, "AUTH_UNAVAILABLE", "token validation failed")
			return
		}
		if resp == nil || !resp.GetValid() || resp.GetUserId() == "" || resp.GetTenantId() == "" {
			code := "TOKEN_INVALID"
			if resp != nil && resp.GetErrorCode() != "" {
				code = resp.GetErrorCode()
			}
			failUnauthorized(c, code, "token is not valid")
			return
		}

		// 平台级端点（租户管理）要求 superadmin；租户级端点只需有效身份。
		if strings.HasPrefix(c.FullPath(), "/api/v1/tenants") && !hasRole(resp.GetRoles(), RoleSuperAdmin) {
			response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden,
				"superadmin role is required", map[string]any{"required_role": RoleSuperAdmin}))
			c.Abort()
			return
		}

		// token 中的 tid 是权威租户来源：覆盖客户端传入的 X-Tenant-ID。
		ctxReq := domain.WithTenant(c.Request.Context(), resp.GetTenantId())
		ctxReq = domain.WithUser(ctxReq, resp.GetUserId())
		c.Request = c.Request.WithContext(ctxReq)
		c.Set(CtxUserID, resp.GetUserId())
		c.Set(CtxToken, token)
		c.Set(CtxRoles, resp.GetRoles())
		c.Set(CtxPolicyVersion, resp.GetPolicyVersion())
		c.Next()
	}
}

func bearerToken(header string) string {
	const prefix = "Bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(header[len(prefix):])
}

func hasRole(roles []string, want string) bool {
	for _, role := range roles {
		if role == want {
			return true
		}
	}
	return false
}

func failUnauthorized(c *gin.Context, code, message string) {
	c.Set(CtxErrorCode, code)
	response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, message,
		map[string]any{"error_code": code}))
	c.Abort()
}
