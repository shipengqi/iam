package handler

import (
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func auditFilterFrom(c *gin.Context) repository.AuditFilter {
	q := c.Request.URL.Query()
	cursor, _ := strconv.ParseInt(q.Get("cursor"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	f := repository.AuditFilter{
		Actor:     strings.TrimSpace(q.Get("actor")),
		ActorLike: strings.TrimSpace(q.Get("actor_like")),
		Action:    strings.TrimSpace(q.Get("action")),
		Target:    strings.TrimSpace(q.Get("target")),
		Cursor:    cursor,
		Limit:     limit,
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			f.From = t
		}
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			f.To = t
		}
	}
	return f
}

func (r *Router) listAuditLogs(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if r.auditSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "audit service not configured", nil))
		return
	}
	rows, err := r.auditSvc.List(ctx, auditFilterFrom(c))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	nextCursor := int64(0)
	if len(rows) > 0 {
		nextCursor = rows[len(rows)-1].ID
	}
	response.OK(c.Writer, map[string]any{
		"items": rows, "next_cursor": nextCursor, "count": len(rows),
	})
}

func (r *Router) exportAuditLogs(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if r.auditSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "audit service not configured", nil))
		return
	}
	csv, err := r.auditSvc.ExportCSV(ctx, auditFilterFrom(c))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Writer.Header().Set("Content-Type", "text/csv; charset=utf-8")
	c.Writer.Header().Set("Content-Disposition", `attachment; filename="audit-logs.csv"`)
	c.Writer.WriteHeader(200)
	_, _ = c.Writer.Write([]byte(csv))
}

func (r *Router) verifyAuditChain(c *gin.Context) {
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if r.auditSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "audit service not configured", nil))
		return
	}
	result, err := r.auditSvc.Verify(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if !result.Valid {
		// 校验失败是「检测到篡改」的确定结论，用 409 表达，而不是 5xx。
		response.Fail(c.Writer, response.NewAPIError(response.CodeConflict, "audit chain verification failed", result))
		return
	}
	response.OK(c.Writer, result)
}
