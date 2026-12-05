package handler

import (
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func (r *Router) requireWebhookSvc(c *gin.Context) (*service.WebhookService, bool) {
	if r.webhookSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "webhook service not configured", nil))
		return nil, false
	}
	return r.webhookSvc, true
}

func (r *Router) createWebhook(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	svc, ok := r.requireWebhookSvc(c)
	if !ok {
		return
	}
	var in service.WebhookInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	view, err := svc.Create(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, view)
}

func (r *Router) listWebhooks(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	svc, ok := r.requireWebhookSvc(c)
	if !ok {
		return
	}
	views, err := svc.List(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": views})
}

func (r *Router) updateWebhook(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	svc, ok := r.requireWebhookSvc(c)
	if !ok {
		return
	}
	var in service.WebhookInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	view, err := svc.Update(ctx, c.Param("id"), in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, view)
}

func (r *Router) deleteWebhook(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	svc, ok := r.requireWebhookSvc(c)
	if !ok {
		return
	}
	if err := svc.Delete(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"deleted": true})
}

func (r *Router) testWebhook(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	svc, ok := r.requireWebhookSvc(c)
	if !ok {
		return
	}
	eventID, err := svc.Test(ctx, c.Param("id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	// 202：事件已入 outbox，不代表投递成功；结果看 deliveries 端点。
	response.WriteJSON(c.Writer, 202, response.Envelope{
		Success: true, Data: map[string]any{"event_id": eventID, "status": "queued"},
		Message: "accepted", Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

func (r *Router) listWebhookDeliveries(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	svc, ok := r.requireWebhookSvc(c)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(c.Query("limit"))
	rows, err := svc.DeliveryRecords(ctx, c.Param("id"), limit)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"items": rows})
}
