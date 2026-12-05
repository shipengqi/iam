package handler

import (
	"context"
	"crypto/subtle"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

// Introspector 是 HTTP introspect 端点所需的决策 seam。
// 生产由本进程的 grpcserver.Server 实现——与 gRPC Authorize 共用同一份逻辑，
// 避免 HTTP 与 gRPC 两条路径给出不同结论。
type Introspector interface {
	Authorize(ctx context.Context, req *authpb.AuthorizeRequest) (*authpb.AuthorizeResponse, error)
}

// IntrospectInput 是资源端 SDK 的请求体。身份不传 userID——由 token 解析，不可伪造。
// TenantID 是调用方（资源服务器）自身的租户，配合 Basic 凭证定位调用方 client。
type IntrospectInput struct {
	TenantID string            `json:"tenant_id"`
	Token    string            `json:"token"`
	Resource string            `json:"resource"`
	Action   string            `json:"action"`
	OrgID    string            `json:"org_id"`
	Attrs    map[string]string `json:"attrs"`
	// DPoP / DPoPMethod / DPoPURL 是资源端为 DPoP-bound token 出示的持有证明。
	// 普通 bearer token 不需要；DPoP-bound token 缺失或校验失败一律 401。
	DPoP       string `json:"dpop,omitempty"`
	DPoPMethod string `json:"dpop_method,omitempty"`
	DPoPURL    string `json:"dpop_url,omitempty"`
}

// introspect 把 token + 资源 + 动作交给同一决策器，返回 allowed / 身份 / 角色。
// 认证/系统失败（error_code 非空）→ 401；策略拒绝 → allowed=false（200）。
func (r *OIDCRouter) introspect(c *gin.Context) {
	var in IntrospectInput
	if err := r.surface.DecodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if strings.TrimSpace(in.Token) == "" || strings.TrimSpace(in.Resource) == "" || strings.TrimSpace(in.Action) == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation,
			"token, resource and action are required", nil))
		return
	}
	// RFC 7662：introspection 端点必须认证调用方。使用 client_secret_basic；
	// 凭证错误一律 401，不区分「client 不存在」与「secret 错误」。
	clientID, secret, ok := c.Request.BasicAuth()
	if !ok {
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized,
			"resource server credentials required", nil))
		return
	}
	caller, err := r.introspectAuth.Authenticate(c.Request.Context(), strings.TrimSpace(in.TenantID), clientID, secret)
	if err != nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized,
			"resource server authentication failed", nil))
		return
	}
	if len(caller.ResourceAudiences) > 0 && !slices.Contains(caller.ResourceAudiences, in.Resource) {
		response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden,
			"resource not in caller's introspection scope", nil))
		return
	}
	// DPoP 持有证明：token 的 cnf.jkt 是唯一权威，证明存在与否都先解析 token。
	// DPoP-bound token 缺证明、证明无效或 jkt 不匹配一律 401，不能降级成 bearer。
	claims, claimsErr := r.keys.VerifyAccessToken(c.Request.Context(), in.Token, in.Resource)
	proof := strings.TrimSpace(in.DPoP)
	if claimsErr == nil && claims.CNFJKT != "" {
		if proof == "" || r.dpopVerify == nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, "DPoP proof required", nil))
			return
		}
		p, err := r.dpopVerify.Verify(c.Request.Context(), proof, in.DPoPMethod, in.DPoPURL, in.Token)
		if err != nil || subtle.ConstantTimeCompare([]byte(claims.CNFJKT), []byte(p.JKT)) != 1 {
			response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, "invalid DPoP proof", nil))
			return
		}
	} else if proof != "" {
		// bearer token 却带证明：拒绝，避免调用方误以为已受 DPoP 保护。
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, "token is not DPoP-bound", nil))
		return
	}
	resp, err := r.introspector.Authorize(c.Request.Context(), &authpb.AuthorizeRequest{
		Token: in.Token, Resource: in.Resource, Action: strings.ToLower(in.Action),
		OrgId: in.OrgID, Attrs: in.Attrs,
	})
	if err != nil || resp == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"introspection failed", nil))
		return
	}
	if resp.GetErrorCode() != "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized,
			"token is not valid", map[string]any{"error_code": resp.GetErrorCode()}))
		return
	}
	response.OK(c.Writer, map[string]any{
		"allowed": resp.GetAllowed(), "user_id": resp.GetUserId(),
		"tenant_id": resp.GetTenantId(), "roles": resp.GetRoles(),
		"policy_version": resp.GetPolicyVersion(), "actor_type": resp.GetActorType(),
	})
}
