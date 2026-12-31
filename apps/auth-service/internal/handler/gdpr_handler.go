package handler

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// dataExport 返回当前已认证用户的个人数据副本。格式只允许 json/csv；
// SQL 注入与路径穿越都不可能，因为文件名是固定的。
func (r *AccountRouter) dataExport(c *gin.Context) {
	req := c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	format := strings.ToLower(strings.TrimSpace(c.Query("format")))
	if format == "" {
		format = "json"
	}
	body, contentType, err := r.gdpr.Export(req.Context(), subject.TenantID, subject.UserID, format)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.recordSubjectAudit(c, subject, "user.data_exported", map[string]any{"format": format}); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Header("Content-Disposition", "attachment; filename=\"iam-personal-data."+format+"\"")
	c.Data(http.StatusOK, contentType, body)
}

// requestDeletion 登记账号遗忘请求：要求近期真实认证，在同一数据库事务内
// 登记请求、软删账号、递增凭据代际、推进 policy_version 并写入持久审计，
// 提交后再清理 Redis 会话。成功后当前会话即失效，响应只返回保留期，
// 不返回可枚举的账号状态；提交前失败可凭原会话安全重试。
func (r *AccountRouter) requestDeletion(c *gin.Context) {
	req := c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	if subject.Session == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil))
		return
	}
	if err := selfservice.RequireRecentAuth(subject.Session.AuthContext(), time.Now().UTC()); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	retainUntil, err := r.gdpr.RequestDeletion(req.Context(), subject.TenantID, subject.UserID, gdpr.RequestMeta{
		IP: c.ClientIP(), UserAgent: req.UserAgent(),
	})
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"retain_until": retainUntil.UTC().Format("2006-01-02T15:04:05Z")})
}

// recordSubjectAudit 把 GDPR 自助操作写成与登录/同意相同的持久审计事实。
// 审计写入失败即请求失败，不能出现「已导出/已删除但无留痕」。
func (r *AccountRouter) recordSubjectAudit(c *gin.Context, subject *Subject, action string, details map[string]any) error {
	eventID, err := mq.NewID()
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "audit event ID unavailable", nil)
	}
	event := notify.AuditEvent{
		ID: eventID, TenantID: subject.TenantID, ActorID: subject.UserID,
		Action: action, Resource: subject.UserID, Outcome: "success",
		IP: c.ClientIP(), UserAgent: c.Request.UserAgent(), Details: details,
	}
	if err := r.auditor.Record(c.Request.Context(), event); err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "privacy audit could not be persisted", nil)
	}
	return nil
}
