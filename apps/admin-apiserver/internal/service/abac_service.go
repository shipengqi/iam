package service

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/rbac"
)

// ABACPolicyInput 是策略写端点的解码目标（与旧 handler 请求体字段一致）。
type ABACPolicyInput struct {
	Name       string         `json:"name"`
	Effect     string         `json:"effect"`
	Resource   string         `json:"resource"`
	Action     string         `json:"action"`
	Conditions map[string]any `json:"conditions"`
	Priority   int            `json:"priority"`
	Enabled    *bool          `json:"enabled"`
}

// ABACService 负责 ABAC 策略的规范化、ID/时间戳生成与仓储调用；
// 变更后的快照失效通过注入的 notifier 上抛，handler 不再直接持有仓储。
type ABACService struct {
	repo   repository.ABACPolicyRepository
	notify func(tenantID string, policyIDs ...string)
}

func NewABACService(repo repository.ABACPolicyRepository, notifier func(string, ...string)) *ABACService {
	return &ABACService{repo: repo, notify: notifier}
}

func (s *ABACService) changed(tenantID, policyID string) {
	if s.notify != nil {
		s.notify(tenantID, policyID)
	}
}

// Create 校验并规范化策略，生成 ID 与时间戳后落库。
func (s *ABACService) Create(ctx context.Context, in ABACPolicyInput) (*domain.ABACPolicy, error) {
	conditions, err := normalizeABACInput(&in)
	if err != nil {
		return nil, err
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	now := time.Now().UTC()
	policy := &domain.ABACPolicy{
		ID: newID("abac"), TenantID: tenantID,
		Name: strings.TrimSpace(in.Name), Effect: in.Effect,
		Resource: strings.TrimSpace(in.Resource), Action: strings.TrimSpace(in.Action),
		ConditionJSON: conditions, Priority: in.Priority, Enabled: enabled,
		CreatedAt: now, UpdatedAt: now,
	}
	if policy.Name == "" {
		policy.Name = policy.ID
	}
	if err := s.repo.Create(ctx, policy); err != nil {
		return nil, err
	}
	s.changed(policy.TenantID, policy.ID)
	return policy, nil
}

// Update 读取既有策略后覆盖可编辑字段，保持 ID/创建时间不变。
func (s *ABACService) Update(ctx context.Context, id string, in ABACPolicyInput) (*domain.ABACPolicy, error) {
	conditions, err := normalizeABACInput(&in)
	if err != nil {
		return nil, err
	}
	policy, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, mapNotFound(err, "policy not found")
	}
	policy.Name = strings.TrimSpace(in.Name)
	policy.Effect = in.Effect
	policy.Resource = strings.TrimSpace(in.Resource)
	policy.Action = strings.TrimSpace(in.Action)
	policy.ConditionJSON = conditions
	policy.Priority = in.Priority
	if in.Enabled != nil {
		policy.Enabled = *in.Enabled
	}
	policy.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, policy); err != nil {
		return nil, err
	}
	s.changed(policy.TenantID, policy.ID)
	return policy, nil
}

func (s *ABACService) Get(ctx context.Context, id string) (*domain.ABACPolicy, error) {
	policy, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return nil, mapNotFound(err, "policy not found")
	}
	return policy, nil
}

// List 返回当前页策略与总数；分页规则复用统一校验（默认 50、上限 200）。
func (s *ABACService) List(ctx context.Context, q string, offset, limit int) ([]domain.ABACPolicy, int, error) {
	page, err := NormalizePagination(offset, limit, PageMax)
	if err != nil {
		return nil, 0, err
	}
	policies, err := s.repo.List(ctx, q, page.Offset, page.Limit)
	if err != nil {
		return nil, 0, err
	}
	total, err := s.repo.Count(ctx, q)
	if err != nil {
		return nil, 0, err
	}
	return policies, total, nil
}

func (s *ABACService) Delete(ctx context.Context, id string) error {
	policy, err := s.repo.GetByID(ctx, id)
	if err != nil {
		return mapNotFound(err, "policy not found")
	}
	if err := s.repo.Delete(ctx, policy.ID); err != nil {
		return mapNotFound(err, "policy not found")
	}
	s.changed(policy.TenantID, policy.ID)
	return nil
}

// normalizeABACInput 把请求字段规范化后写回入参，返回序列化后的 conditions。
func normalizeABACInput(in *ABACPolicyInput) (string, error) {
	in.Effect = strings.ToLower(strings.TrimSpace(in.Effect))
	if in.Effect != "allow" && in.Effect != "deny" {
		return "", response.NewAPIError(response.CodeValidation, "effect must be allow or deny", nil)
	}
	if strings.TrimSpace(in.Resource) == "" || strings.TrimSpace(in.Action) == "" {
		return "", response.NewAPIError(response.CodeValidation, "resource and action are required", nil)
	}
	if in.Conditions == nil {
		in.Conditions = map[string]any{}
	}
	if err := rbac.ValidateCondition(in.Conditions); err != nil {
		return "", response.NewAPIError(response.CodeValidation, err.Error(), nil)
	}
	conditions, err := json.Marshal(in.Conditions)
	if err != nil {
		return "", response.NewAPIError(response.CodeValidation, "conditions must be a JSON object", nil)
	}
	return string(conditions), nil
}
