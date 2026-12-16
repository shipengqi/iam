package handler

import (
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// auditFilterFrom 解析审计查询参数。空值表示不限制；任何非法值显式返回 400，
// 不再静默回退默认值或忽略过滤条件（ADMIN-28）。
func auditFilterFrom(c *gin.Context) (repository.AuditFilter, error) {
	q := c.Request.URL.Query()
	f := repository.AuditFilter{
		Actor:     strings.TrimSpace(q.Get("actor")),
		ActorLike: strings.TrimSpace(q.Get("actor_like")),
		Action:    strings.TrimSpace(q.Get("action")),
		Target:    strings.TrimSpace(q.Get("target")),
	}
	if raw := strings.TrimSpace(q.Get("cursor")); raw != "" {
		cursor, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || cursor < 0 {
			return repository.AuditFilter{}, invalidAuditQuery("cursor", "cursor must be a non-negative integer")
		}
		f.Cursor = cursor
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil || limit < 1 || limit > repository.AuditListLimitMax {
			return repository.AuditFilter{}, invalidAuditQuery("limit",
				"limit must be an integer between 1 and "+strconv.Itoa(repository.AuditListLimitMax))
		}
		f.Limit = limit
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return repository.AuditFilter{}, invalidAuditQuery("from", "from must be an RFC3339 timestamp")
		}
		f.From = t
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return repository.AuditFilter{}, invalidAuditQuery("to", "to must be an RFC3339 timestamp")
		}
		f.To = t
	}
	return f, nil
}

func invalidAuditQuery(field, message string) error {
	return response.NewAPIError(response.CodeValidation, "invalid audit query", map[string]string{
		field: message,
	})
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
	filter, err := auditFilterFrom(c)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	rows, err := r.auditSvc.List(ctx, filter)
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
	filter, err := auditFilterFrom(c)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	csv, err := r.auditSvc.ExportCSV(ctx, filter)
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
