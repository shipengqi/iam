package handler

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type abacPolicyInput struct {
	Name       string         `json:"name"`
	Effect     string         `json:"effect"`
	Resource   string         `json:"resource"`
	Action     string         `json:"action"`
	Conditions map[string]any `json:"conditions"`
	Priority   int            `json:"priority"`
	Enabled    *bool          `json:"enabled"`
}

func validateABACInput(in *abacPolicyInput) *response.APIError {
	in.Effect = strings.ToLower(strings.TrimSpace(in.Effect))
	if in.Effect != "allow" && in.Effect != "deny" {
		return response.NewAPIError(response.CodeValidation, "effect must be allow or deny", nil)
	}
	if strings.TrimSpace(in.Resource) == "" || strings.TrimSpace(in.Action) == "" {
		return response.NewAPIError(response.CodeValidation, "resource and action are required", nil)
	}
	if _, err := json.Marshal(in.Conditions); err != nil {
		return response.NewAPIError(response.CodeValidation, "conditions must be a JSON object", nil)
	}
	return nil
}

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
	// 本地快照失效经统一 seam；freshness 聚合了 Enforcer/ABAC 等所有 adapter。
	// 未注入时回退到直接失效引擎，保持测试与旧装配行为。
	if r.freshness != nil {
		r.freshness.Invalidate(tenantID)
	} else if r.abacEngine != nil {
		r.abacEngine.Invalidate(tenantID)
	}
	if r.policyEvents != nil {
		if err := r.policyEvents.Publish(context.Background(), tenantID, affected...); err != nil {
			slog.Warn("publish policy changed event failed", "error", err, "tenant", tenantID)
		}
	}
}

func (r *Router) requireABACRepo(c *gin.Context) bool {
	if r.abacRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "ABAC policy repository not configured", nil))
		return false
	}
	return true
}

func (r *Router) createABACPolicy(c *gin.Context) {
	if !r.requireABACRepo(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in abacPolicyInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if apiErr := validateABACInput(&in); apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	conditions, _ := json.Marshal(in.Conditions)
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	now := time.Now().UTC()
	policy := &domain.ABACPolicy{
		ID: "abac_" + randomToken(12), TenantID: tenantID,
		Name: strings.TrimSpace(in.Name), Effect: in.Effect,
		Resource: strings.TrimSpace(in.Resource), Action: strings.TrimSpace(in.Action),
		ConditionJSON: string(conditions), Priority: in.Priority, Enabled: enabled,
		CreatedAt: now, UpdatedAt: now,
	}
	if policy.Name == "" {
		policy.Name = policy.ID
	}
	if err := r.abacRepo.Create(ctx, policy); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	r.invalidateABAC(policy.TenantID, policy.ID)
	response.Created(c.Writer, abacPolicyJSON(policy))
}

func (r *Router) listABACPolicies(c *gin.Context) {
	if !r.requireABACRepo(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	offset, _ := strconv.Atoi(c.Query("offset"))
	limit, _ := strconv.Atoi(c.Query("limit"))
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	policies, err := r.abacRepo.List(ctx, offset, limit)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	total, err := r.abacRepo.Count(ctx)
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
	if !r.requireABACRepo(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	policy, err := r.abacRepo.GetByID(ctx, c.Param("id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, abacPolicyJSON(policy))
}

func (r *Router) updateABACPolicy(c *gin.Context) {
	if !r.requireABACRepo(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	policy, err := r.abacRepo.GetByID(ctx, c.Param("id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in abacPolicyInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if apiErr := validateABACInput(&in); apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	conditions, _ := json.Marshal(in.Conditions)
	policy.Name = strings.TrimSpace(in.Name)
	policy.Effect = in.Effect
	policy.Resource = strings.TrimSpace(in.Resource)
	policy.Action = strings.TrimSpace(in.Action)
	policy.ConditionJSON = string(conditions)
	policy.Priority = in.Priority
	if in.Enabled != nil {
		policy.Enabled = *in.Enabled
	}
	if err := r.abacRepo.Update(ctx, policy); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	r.invalidateABAC(policy.TenantID, policy.ID)
	response.OK(c.Writer, abacPolicyJSON(policy))
}

func (r *Router) deleteABACPolicy(c *gin.Context) {
	if !r.requireABACRepo(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	policy, err := r.abacRepo.GetByID(ctx, c.Param("id"))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.abacRepo.Delete(ctx, policy.ID); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	r.invalidateABAC(policy.TenantID, policy.ID)
	c.Status(http.StatusNoContent)
}
