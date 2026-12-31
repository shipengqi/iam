package handler

import (
	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// termsAccept 记录当前已认证用户对生效版本的同意。
// 身份只来自可信 SSO 会话；IP/UA 来自请求，可信 IP 依赖部署层 TRUSTED_PROXIES。
func (r *AccountRouter) termsAccept(c *gin.Context) {
	req := c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	var in struct {
		VersionIDs []string `json:"version_ids"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	ip := c.ClientIP()
	if err := r.terms.Accept(req.Context(), subject.TenantID, subject.UserID,
		in.VersionIDs, ip, req.UserAgent()); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	eventID, err := mq.NewID()
	if err != nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "audit event ID unavailable", nil))
		return
	}
	event := notify.AuditEvent{
		ID: eventID, TenantID: subject.TenantID, ActorID: subject.UserID,
		Action: "terms.accepted", Resource: subject.UserID, Outcome: "success",
		IP: ip, UserAgent: req.UserAgent(),
		Details: map[string]any{"version_ids": in.VersionIDs},
	}
	if err := r.auditor.Record(req.Context(), event); err != nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"terms acceptance audit could not be persisted", nil))
		return
	}
	response.OK(c.Writer, map[string]any{"accepted": len(in.VersionIDs)})
}
