package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 组 → 角色绑定的 HTTP 适配层：只做解码、租户上下文与响应，不承载授权规则。

func (r *Router) groupGrantContext(c *gin.Context) bool {
	if r.groupGrantSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "group grant service not configured", nil))
		return false
	}
	if _, err := r.tenantContext(c.Request); err != nil {
		response.Fail(c.Writer, err)
		return false
	}
	return true
}

func (r *Router) createGroupBinding(c *gin.Context) {
	if !r.groupGrantContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	var in service.GroupBindingInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	binding, err := r.groupGrantSvc.Create(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, binding)
}

func (r *Router) listGroupBindings(c *gin.Context) {
	if !r.groupGrantContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	items, err := r.groupGrantSvc.List(ctx, c.Query("group_id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": items})
}

func (r *Router) listGroupEffectiveGrants(c *gin.Context) {
	if !r.groupGrantContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	items, err := r.groupGrantSvc.EffectiveGrants(ctx, c.Query("group_id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": items})
}

func (r *Router) deleteGroupBinding(c *gin.Context) {
	if !r.groupGrantContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	if err := r.groupGrantSvc.Revoke(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (r *Router) listGroups(c *gin.Context) {
	if !r.groupGrantContext(c) {
		return
	}
	ctx, _ := r.tenantContext(c.Request)
	offset, limit, err := parsePage(c.Request, service.PageDefaultABAC, service.PageMax)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	items, err := r.groupGrantSvc.ListGroups(ctx, offset, limit)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": items})
}
