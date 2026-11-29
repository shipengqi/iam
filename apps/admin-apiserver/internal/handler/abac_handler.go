package handler

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func abacPolicyJSON(policy *domain.ABACPolicy) gin.H {
	conditions := map[string]any{}
	if policy.ConditionJSON != "" {
		_ = json.Unmarshal([]byte(policy.ConditionJSON), &conditions)
	}
	return gin.H{
		"id": policy.ID, "tenant_id": policy.TenantID, "name": policy.Name,
		"effect": policy.Effect, "resource": policy.Resource, "action": policy.Action,
		"conditions": conditions, "priority": policy.Priority, "enabled": policy.Enabled,
		"created_at": policy.CreatedAt, "updated_at": policy.UpdatedAt,
	}
}

func (r *Router) invalidateABAC(tenantID string, affected ...string) {
	if tenantID == "" {
		return
	}
	// 策略判定已集中在 auth-service：递增版本 + 广播带真实版本的 policy.changed，
	// 让所有 auth-service 实例重载该租户策略（版本对账可用）。
	if r.policyChange != nil {
		if _, err := r.policyChange.Bump(context.Background(), tenantID, affected...); err != nil {
			slog.Warn("bump ABAC policy version failed", "error", err, "tenant", tenantID)
		}
	} else if r.policyEvents != nil {
		// 未注入编排的测试/本地装配：保留只广播的旧行为。
		if err := r.policyEvents.Publish(context.Background(), tenantID, affected...); err != nil {
			slog.Warn("publish policy changed event failed", "error", err, "tenant", tenantID)
		}
	}
}

func (r *Router) requireABAC(c *gin.Context) bool {
	if r.abacSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "ABAC policy repository not configured", nil))
		return false
	}
	return true
}

func (r *Router) createABACPolicy(c *gin.Context) {
	if !r.requireABAC(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in service.ABACPolicyInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	policy, err := r.abacSvc.Create(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, abacPolicyJSON(policy))
}

func (r *Router) listABACPolicies(c *gin.Context) {
	if !r.requireABAC(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	offset, limit, err := parsePage(c.Request, service.PageDefaultABAC, service.PageMax)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	policies, total, err := r.abacSvc.List(ctx, offset, limit)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	items := make([]gin.H, 0, len(policies))
	for i := range policies {
		items = append(items, abacPolicyJSON(&policies[i]))
	}
	response.OK(c.Writer, gin.H{"items": items, "total": total, "offset": offset, "limit": limit})
}

func (r *Router) getABACPolicy(c *gin.Context) {
	if !r.requireABAC(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	policy, err := r.abacSvc.Get(ctx, c.Param("id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, abacPolicyJSON(policy))
}

func (r *Router) updateABACPolicy(c *gin.Context) {
	if !r.requireABAC(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in service.ABACPolicyInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	policy, err := r.abacSvc.Update(ctx, c.Param("id"), in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, abacPolicyJSON(policy))
}

func (r *Router) deleteABACPolicy(c *gin.Context) {
	if !r.requireABAC(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.abacSvc.Delete(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	c.Status(http.StatusNoContent)
}
