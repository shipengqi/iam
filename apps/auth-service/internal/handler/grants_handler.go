package handler

import (
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// resolveSelf 支持 Bearer token 与 SSO Cookie 两种可信身份来源，
// 使托管页 /account（SSO Cookie）与外部 RP（Bearer）共用同一组自助授权端点。
func (r *AccountRouter) resolveSelf(c *gin.Context) (tenantID, userID string, ok bool) {
	header := c.Request.Header.Get("Authorization")
	if strings.HasPrefix(header, "Bearer ") {
		resolved, reason, _ := r.identity.Resolve(c.Request.Context(), strings.TrimPrefix(header, "Bearer "), c.Param("tenantID"))
		if reason != "" {
			code := response.CodeUnauthorized
			if reason == identity.ReasonStateUnavailable {
				code = response.CodeStateUnavailable
			}
			response.Fail(c.Writer, response.NewAPIError(code, "identity unavailable", nil))
			return "", "", false
		}
		return resolved.Claims.TenantID, resolved.Claims.Subject, true
	}
	subject, apiErr := r.subject.Resolve(c.Request, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return "", "", false
	}
	return subject.TenantID, subject.UserID, true
}

// listGrants 返回当前用户已授权且未撤销的应用列表。
func (r *AccountRouter) listGrants(c *gin.Context) {
	tenantID, userID, ok := r.resolveSelf(c)
	if !ok {
		return
	}
	ctx := domain.WithTenant(c.Request.Context(), tenantID)
	grants, err := r.consents.List(ctx, tenantID, userID)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	out := make([]map[string]any, 0, len(grants))
	for _, g := range grants {
		clientName := g.ClientID
		if r.clients != nil {
			if cl, err := r.clients.GetByClientID(ctx, tenantID, g.ClientID); err == nil && cl != nil && strings.TrimSpace(cl.Name) != "" {
				clientName = cl.Name
			}
		}
		out = append(out, map[string]any{
			"id":          g.ID,
			"client_id":   g.ClientID,
			"client_name": clientName,
			"scopes":      strings.Fields(g.Scopes),
			"granted_at":  g.GrantedAt,
		})
	}
	response.OK(c.Writer, map[string]any{"grants": out})
}

// revokeGrant 撤销一个已授权应用；凭据门禁在下一次校验时即拒绝该 client 的 token。
func (r *AccountRouter) revokeGrant(c *gin.Context) {
	tenantID, userID, ok := r.resolveSelf(c)
	if !ok {
		return
	}
	var in struct {
		ClientID string `json:"client_id"`
	}
	if err := r.surface.DecodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if strings.TrimSpace(in.ClientID) == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "client_id is required", nil))
		return
	}
	ctx := domain.WithTenant(c.Request.Context(), tenantID)
	if err := r.consents.Revoke(ctx, tenantID, userID, in.ClientID); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"revoked": true})
}
