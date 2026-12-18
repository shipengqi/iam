// Package auth 提供管理面鉴权中间件：通过 gRPC 调用 auth-service 做权威校验。
// 管理面不得直接读取 auth-service 的 token/session/user 表。
package auth

import (
	"context"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/admincontract"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// 注入到 gin.Context 的键，供 handler / 审计日志使用。
const (
	CtxUserID            = "auth_user_id"
	CtxIdentityTenantID  = "auth_identity_tenant_id"
	CtxPlatformAuthority = "auth_platform_authority"
	// CtxToken 保存已验签的原始 Bearer token，供下游 Authorize 调用复用——
	// 身份仍由 auth-service 从 token 解析，admin 不从中提取身份做判定。
	CtxToken         = "auth_token"
	CtxRoles         = "auth_roles"
	CtxPolicyVersion = "auth_policy_version"
	CtxErrorCode     = "auth_error_code"

	// RoleSuperAdmin is a legacy business label; it never proves platform authority.
	RoleSuperAdmin = "superadmin"
)

const defaultTimeout = 2 * time.Second

const (
	codeAuthUnavailable  = "AUTH_UNAVAILABLE"
	codeStateUnavailable = response.CodeStateUnavailable
)

// AuthorizeClient 与 authpb.AuthServiceClient.Authorize 签名一致，便于单测注入桩。
// 一跳合并：认证与资源鉴权都在 Authorize 内完成，身份从 token 解析不可伪造，
// 响应带回角色与判定结果，admin 不再逐请求调两次 auth-service。
type AuthorizeClient interface {
	Authorize(ctx context.Context, in *authpb.AuthorizeRequest, opts ...grpc.CallOption) (*authpb.AuthorizeResponse, error)
}

// Middleware 持有 gRPC 客户端并处理认证 + 鉴权（单跳）。
type Middleware struct {
	client  AuthorizeClient
	timeout time.Duration
}

func New(client AuthorizeClient) *Middleware {
	return &Middleware{client: client, timeout: defaultTimeout}
}

func (m *Middleware) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		token := bearerToken(c.GetHeader("Authorization"))
		if token == "" {
			failUnauthorized(c, "TOKEN_MISSING", "authorization token is required")
			return
		}
		if m.client == nil {
			failUnavailable(c, codeAuthUnavailable, "authorize client is not configured")
			return
		}

		permission, ok := admincontract.PermissionFor(c.Request.Method, c.FullPath())
		if !ok {
			forbid(c, "permission for route is not declared")
			return
		}
		ctx, cancel := context.WithTimeout(c.Request.Context(), m.timeout)
		defer cancel()
		// transport path 保留给平台授权分支；策略对象由显式语义权限坐标承载，
		// 不再借道 attrs（attrs 只放 ABAC 属性）。
		resp, err := m.client.Authorize(ctx, &authpb.AuthorizeRequest{
			Token:              token,
			TenantId:           requestTargetTenant(c),
			Resource:           c.FullPath(),
			Action:             strings.ToLower(c.Request.Method),
			OrgId:              requestOrgID(c),
			Attrs:              flattenAttrs(requestAttributes(c)),
			PermissionResource: permission.Resource,
			PermissionAction:   permission.Action,
		})
		if err != nil {
			// 传输/上游故障不是凭据失效：503 可重试，避免 SDK 401 刷新风暴。
			failUnavailable(c, codeAuthUnavailable, "authorize call failed")
			return
		}
		// 凭据失效 → 401；租户生命周期/策略拒绝 → 403；状态不可确认 → 503。
		if resp == nil || resp.GetUserId() == "" || resp.GetTenantId() == "" {
			code := "TOKEN_INVALID"
			if resp != nil && resp.GetErrorCode() != "" {
				code = resp.GetErrorCode()
			}
			failByCode(c, code, "token is not valid")
			return
		}
		if resp.GetErrorCode() != "" {
			failByCode(c, resp.GetErrorCode(), "authorization failed")
			return
		}
		if !resp.GetAllowed() {
			forbid(c, "permission denied")
			return
		}

		// Platform authority is independent from all ordinary role codes.
		if strings.HasPrefix(c.FullPath(), "/api/v1/tenants") &&
			!admincontract.TenantScopedPath(c.FullPath()) && !resp.GetPlatformAuthority() {
			forbid(c, "independent platform authority is required")
			return
		}
		c.Set(CtxIdentityTenantID, resp.GetIdentityTenantId())
		c.Set(CtxPlatformAuthority, resp.GetPlatformAuthority())

		// 把判定结果放进 request context 供下游 checker 读取（一跳合并后不再发 RPC）。
		ctxReq := WithDecision(c.Request.Context(), Decision{
			Allowed: true, TenantID: resp.GetTenantId(), Subject: resp.GetUserId(),
			OrgID: requestOrgID(c), Resource: permission.Resource, Action: permission.Action,
		})
		ctxReq = domain.WithTenant(ctxReq, resp.GetTenantId())
		ctxReq = domain.WithUser(ctxReq, resp.GetUserId())
		ctxReq = domain.WithIdentityTenant(ctxReq, resp.GetIdentityTenantId())
		ctxReq = domain.WithPlatformAuthority(ctxReq, resp.GetPlatformAuthority())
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

// Candidates become trusted targets only after auth verifies current authority.
func requestTargetTenant(c *gin.Context) string {
	if strings.HasPrefix(c.FullPath(), "/api/v1/tenants/") {
		return c.Param("id")
	}
	return strings.TrimSpace(c.GetHeader("X-Tenant-ID"))
}

func failByCode(c *gin.Context, code, message string) {
	switch {
	case code == codeAuthUnavailable || code == codeStateUnavailable:
		failUnavailable(c, code, message)
	case isTenantLifecycleCode(code) || code == response.CodeForbidden:
		failForbiddenWithCode(c, code, message)
	default:
		failUnauthorized(c, code, message)
	}
}

// isTenantLifecycleCode 与 tenantadmission 的机器码保持一致（不引入跨模块 import）。
// 租户生命周期与身份域不匹配都是确定性业务判定（403），不是凭据失效；
// 映射成 401 会让 SDK 误判为 token 过期并触发刷新风暴。TENANT_MISMATCH 由
// grpcserver 在跨租户目标非平台授权时返回，因此也归入此类。
func isTenantLifecycleCode(code string) bool {
	switch code {
	case "TENANT_DISABLED", "TENANT_DELETED", "TENANT_NOT_FOUND", "TENANT_REGION_MISMATCH", "TENANT_MISMATCH":
		return true
	default:
		return false
	}
}

func failUnauthorized(c *gin.Context, code, message string) {
	c.Set(CtxErrorCode, code)
	response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, message,
		map[string]any{"error_code": code}))
	c.Abort()
}

func failForbiddenWithCode(c *gin.Context, code, message string) {
	c.Set(CtxErrorCode, code)
	response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, message,
		map[string]any{"error_code": code}))
	c.Abort()
}

func failUnavailable(c *gin.Context, code, message string) {
	c.Set(CtxErrorCode, code)
	response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, message,
		map[string]any{"error_code": code}))
	c.Abort()
}
