package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func (r *Router) requireApps(w http.ResponseWriter) (*service.AppService, bool) {
	if r.appSvc == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "application management is not configured", nil))
		return nil, false
	}
	return r.appSvc, true
}

func (r *Router) createApp(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	svc, ok := r.requireApps(w)
	if !ok {
		return
	}
	var in service.AppCreateInput
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	secret, app, err := svc.Create(ctx, in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	data := map[string]any{"app": app}
	if secret != "" {
		data["client_secret"] = secret
	}
	response.Created(w, data)
}

func (r *Router) listApps(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	svc, ok := r.requireApps(w)
	if !ok {
		return
	}
	apps, err := svc.List(ctx)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, apps)
}

func (r *Router) getApp(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	svc, ok := r.requireApps(w)
	if !ok {
		return
	}
	app, err := svc.Get(ctx, c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, app)
}

func (r *Router) updateApp(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	svc, ok := r.requireApps(w)
	if !ok {
		return
	}
	var in service.AppUpdateInput
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	app, err := svc.Update(ctx, c.Param("id"), in)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, app)
}

func (r *Router) deleteApp(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	svc, ok := r.requireApps(w)
	if !ok {
		return
	}
	if err := svc.Delete(ctx, c.Param("id")); err != nil {
		response.Fail(w, err)
		return
	}
	response.NoContent(w)
}

func (r *Router) rotateAppSecret(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	svc, ok := r.requireApps(w)
	if !ok {
		return
	}
	secret, err := svc.RotateSecret(ctx, c.Param("id"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"client_secret": secret})
}

func (r *Router) logoutAllUser(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx, err := r.tenantContext(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if err := r.userSvc.LogoutAll(ctx, c.Param("id")); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]string{"message": "all sessions revoked"})
}
