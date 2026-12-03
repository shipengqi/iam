package handler

import (
	"encoding/json"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// WithBranding 注入品牌草稿/发布模块。handler 只做租户提取与 JSON 转发，
// wire 校验、版本推进和审计事实全部由 BrandingService 内部完成。
func WithBranding(svc *service.BrandingService) RouterOption {
	return func(r *Router) { r.brandingSvc = svc }
}

func (r *Router) requireBranding(c *gin.Context) bool {
	if r.brandingSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "branding module not configured", nil))
		return false
	}
	return true
}

func (r *Router) getOwnBranding(c *gin.Context) {
	if !r.requireBranding(c) {
		return
	}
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
	if !r.requireBranding(c) {
		return
	}
	tenantID, ok := domain.TenantIDFromContext(c.Request.Context())
	if !ok {
		response.Fail(c.Writer, response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil))
		return
	}
	var raw json.RawMessage
	if err := decodeJSON(c.Request, &raw); err != nil {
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
	if !r.requireBranding(c) {
		return
	}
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
