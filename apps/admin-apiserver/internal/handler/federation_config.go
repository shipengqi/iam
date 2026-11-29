package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// WithFederationConfig 注入外部 IdP 与 SCIM Token 仓储。
func WithFederationConfig(idps repository.IdentityProviderRepository, tokens repository.SCIMTokenRepository) RouterOption {
	return func(r *Router) {
		r.idpRepo = idps
		r.tokenRepo = tokens
	}
}

func (r *Router) requireIdP(c *gin.Context) bool {
	if r.idpSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "identity provider repository not configured", nil))
		return false
	}
	return true
}

func (r *Router) requireSCIMToken(c *gin.Context) bool {
	if r.scimTokenSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "SCIM token repository not configured", nil))
		return false
	}
	return true
}

func (r *Router) createIdP(c *gin.Context) {
	if !r.requireIdP(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in service.IdPCreateInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	provider, err := r.idpSvc.Create(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, provider)
}

func (r *Router) listIdPs(c *gin.Context) {
	if !r.requireIdP(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	providers, err := r.idpSvc.List(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"providers": providers})
}

func (r *Router) updateIdP(c *gin.Context) {
	if !r.requireIdP(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in service.IdPUpdateInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.idpSvc.Update(ctx, c.Param("key"), in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "updated"})
}

func (r *Router) deleteIdP(c *gin.Context) {
	if !r.requireIdP(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.idpSvc.Delete(ctx, c.Param("key")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "deleted"})
}

func (r *Router) createSCIMToken(c *gin.Context) {
	if !r.requireSCIMToken(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in service.SCIMTokenCreateInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	record, token, err := r.scimTokenSvc.Create(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	// 明文 Token 仅此一次返回。
	response.Created(c.Writer, map[string]any{
		"id": record.ID, "name": record.Name, "user_id": record.UserID,
		"prefix": record.Prefix, "token": token,
	})
}

func (r *Router) listSCIMTokens(c *gin.Context) {
	if !r.requireSCIMToken(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	tokens, err := r.scimTokenSvc.List(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"tokens": tokens})
}

func (r *Router) revokeSCIMToken(c *gin.Context) {
	if !r.requireSCIMToken(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.scimTokenSvc.Revoke(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "revoked"})
}
