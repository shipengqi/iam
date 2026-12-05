package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/configwire"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func (r *Router) getOwnBranding(c *gin.Context) {
	tenantID, ok := domain.TenantIDFromContext(c.Request.Context())
	if !ok {
		response.Fail(c.Writer, response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil))
		return
	}
	view, err := r.brandingSvc.Get(c.Request.Context(), tenantID)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, view)
}

func (r *Router) saveBrandingDraft(c *gin.Context) {
	tenantID, ok := domain.TenantIDFromContext(c.Request.Context())
	if !ok {
		response.Fail(c.Writer, response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil))
		return
	}
	raw, err := configwire.ReadBody(c.Request.Body)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	view, err := r.brandingSvc.SaveDraft(c.Request.Context(), tenantID, raw)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, view)
}

func (r *Router) publishBranding(c *gin.Context) {
	tenantID, ok := domain.TenantIDFromContext(c.Request.Context())
	if !ok {
		response.Fail(c.Writer, response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil))
		return
	}
	view, err := r.brandingSvc.Publish(c.Request.Context(), tenantID)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, view)
}
