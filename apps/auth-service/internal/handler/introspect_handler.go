package handler

import (
	"context"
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

// SetIntrospector 注入决策器；未注入时 introspect 端点 fail-closed（503）。
func (r *OIDCRouter) SetIntrospector(i Introspector) { r.introspector = i }

// IntrospectInput 是浏览器端 SDK 的请求体。身份不传 userID——由 token 解析，不可伪造。
type IntrospectInput struct {
	Token    string            `json:"token"`
	Resource string            `json:"resource"`
	Action   string            `json:"action"`
	OrgID    string            `json:"org_id"`
	Attrs    map[string]string `json:"attrs"`
}

// introspect 把 token + 资源 + 动作交给同一决策器，返回 allowed / 身份 / 角色。
// 认证/系统失败（error_code 非空）→ 401；策略拒绝 → allowed=false（200）。
func (r *OIDCRouter) introspect(c *gin.Context) {
	if r.introspector == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"introspection not configured", nil))
		return
	}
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
		"policy_version": resp.GetPolicyVersion(),
	})
}
