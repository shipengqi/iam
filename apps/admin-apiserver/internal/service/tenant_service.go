package service

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// VersionBumper 原子递增租户策略版本并广播失效事件。
// 由 policychange.Service 实现；单测可用计数替身。
type VersionBumper interface {
	Bump(ctx context.Context, tenantID string, affected ...string) (int64, error)
}

// TenantService 处理租户业务逻辑。
type TenantService struct {
	repo  repository.TenantRepository
	bumper VersionBumper
}

func NewTenantService(repo repository.TenantRepository) *TenantService {
	return &TenantService{repo: repo}
}

// SetVersionBumper 注入策略变更编排。未注入时 bumpVersion 回退到仓储的原子递增，
// 但不会广播 MQ——生产必须由 main 注入 policychange.Service 以保证多实例失效。
func (s *TenantService) SetVersionBumper(b VersionBumper) { s.bumper = b }

// bumpVersion 是版本递增的唯一入口。优先走 policychange（原子递增 + MQ 广播），
// 未注入时降级到仓储的原子递增（仍避免读-改-写竞态，只是没有跨实例广播）。
func (s *TenantService) bumpVersion(ctx context.Context, tenantID string) (int64, error) {
	if s.bumper != nil {
		return s.bumper.Bump(ctx, tenantID)
	}
	return s.repo.BumpPolicyVersion(ctx, tenantID)
}

var (
	tenantCodeRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	tenantRegionRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

func validateRegion(region string) error {
	if region == "" {
		return nil
	}
	if !tenantRegionRe.MatchString(region) {
		return response.NewAPIError(response.CodeValidation, "invalid region", map[string]string{
			"region": "must be 1-32 lowercase letters, digits or hyphens",
		})
	}
	return nil
}

// Create 创建租户。生成 ID、规范化字段、校验 code 唯一性。
func (s *TenantService) Create(ctx context.Context, input TenantCreateInput) (*domain.Tenant, error) {
	code := strings.ToLower(strings.TrimSpace(input.Code))
	if !tenantCodeRe.MatchString(code) {
		return nil, response.NewAPIError(response.CodeValidation, "invalid tenant code", map[string]string{
			"code": "must be 2-63 lowercase letters, digits or hyphens",
		})
	}
	if strings.TrimSpace(input.Name) == "" {
		return nil, response.NewAPIError(response.CodeValidation, "name is required", nil)
	}
	region := strings.ToLower(strings.TrimSpace(input.Region))
	if err := validateRegion(region); err != nil {
		return nil, err
	}
	exists, err := s.repo.ExistsByCode(ctx, code)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, response.NewAPIError(response.CodeConflict, "tenant code already exists", nil)
	}

	now := time.Now().UTC()
	defaultCfg := domain.DefaultTenantConfig()
	authJSON, pwJSON, loginJSON, err := defaultCfg.ToJSON()
	if err != nil {
		return nil, err
	}
	t := &domain.Tenant{
		ID:             newID("t"),
		Code:           code,
		Name:           strings.TrimSpace(input.Name),
		Status:         "active",
		StorageMode:    "shared",
		AuthPolicy:     authJSON,
		PasswordPolicy: pwJSON,
		LoginPolicy:    loginJSON,
		PolicyVersion:  1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if input.Domain != "" {
		t.Domain = strings.TrimSpace(input.Domain)
	}
	t.Region = region
	if input.StorageMode == "dedicated" {
		t.StorageMode = "dedicated"
	}
	if err := s.repo.Create(ctx, t); err != nil {
		return nil, err
	}
	return t, nil
}

func (s *TenantService) Get(ctx context.Context, id string) (*domain.Tenant, error) {
	if strings.TrimSpace(id) == "" {
		return nil, response.NewAPIError(response.CodeValidation, "id is required", nil)
	}
	t, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "tenant not found", nil)
	}
	return t, err
}

func (s *TenantService) List(ctx context.Context, offset, limit int) ([]domain.Tenant, error) {
	page, err := NormalizePagination(offset, limit, PageMaxTenant)
	if err != nil {
		return nil, err
	}
	return s.repo.List(ctx, page.Offset, page.Limit)
}

// Update 更新租户基础字段。地域与状态都是准入语义：真正变化时递增 policy_version，
// 让 auth 侧的 version 对账立即重载并重新判定；name/domain 变化不递增。
func (s *TenantService) Update(ctx context.Context, id string, input TenantUpdateInput) (*domain.Tenant, error) {
	t, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "tenant not found", nil)
	}
	if err != nil {
		return nil, err
	}
	regionChanged := false
	statusChanged := false
	if input.Name != nil {
		name := strings.TrimSpace(*input.Name)
		if name == "" {
			return nil, response.NewAPIError(response.CodeValidation, "name cannot be empty", nil)
		}
		t.Name = name
	}
	if input.Domain != nil {
		t.Domain = strings.TrimSpace(*input.Domain)
	}
	if input.Region != nil {
		region := strings.ToLower(strings.TrimSpace(*input.Region))
		if err := validateRegion(region); err != nil {
			return nil, err
		}
		if region != t.Region {
			t.Region = region
			regionChanged = true
		}
	}
	if input.Status != nil {
		if *input.Status != "active" && *input.Status != "suspended" {
			return nil, response.NewAPIError(response.CodeValidation, "invalid status", nil)
		}
		if *input.Status != t.Status {
			statusChanged = true
		}
		t.Status = *input.Status
	}
	t.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, t); err != nil {
		return nil, err
	}
	// 地域/状态变化：业务字段落库后原子递增版本并广播，让 auth 侧 version 对账
	// 与 MQ 失效都能立即发现。用 bumpVersion 而非 stale 的 t.PolicyVersion++，
	// 避免与并发策略变更互相覆盖。回读新版本写入返回值，供调用方断言。
	if regionChanged || statusChanged {
		v, err := s.bumpVersion(ctx, id)
		if err != nil {
			return nil, err
		}
		t.PolicyVersion = v
	}
	return t, nil
}

func (s *TenantService) Delete(ctx context.Context, id string) error {
	if _, err := s.repo.GetByID(ctx, id); err == repository.ErrNotFound {
		return response.NewAPIError(response.CodeNotFound, "tenant not found", nil)
	}
	// 先递增版本再软删除：缓存中的 active 快照必须在同一权威变更中发现删除。
	// 软删后 repository 的 BumpPolicyVersion 因 deleted_at IS NULL 不再命中，
	// 因此顺序不能反过来。若后续 Delete 失败，多一次版本递增不会放宽权限。
	if _, err := s.bumpVersion(ctx, id); err != nil {
		return err
	}
	return s.repo.Delete(ctx, id)
}

// GetConfig 返回租户的可配置策略（SSO 开关、密码强度、登录保护）。
func (s *TenantService) GetConfig(ctx context.Context, id string) (*domain.TenantConfig, error) {
	t, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "tenant not found", nil)
	}
	if err != nil {
		return nil, err
	}
	cfg, err := t.Config()
	if err != nil {
		return nil, response.NewAPIError(response.CodeInternal, "invalid tenant config", nil)
	}
	return &cfg, nil
}

// UpdateConfig 更新租户策略。校验后写入三个 JSON 列，并递增 policy_version 触发各实例重载。
func (s *TenantService) UpdateConfig(ctx context.Context, id string, cfg domain.TenantConfig) (*domain.TenantConfig, error) {
	if err := cfg.Validate(); err != nil {
		return nil, response.NewAPIError(response.CodeValidation, "invalid tenant config", map[string]string{
			"detail": err.Error(),
		})
	}
	t, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "tenant not found", nil)
	}
	if err != nil {
		return nil, err
	}
	authJSON, pwJSON, loginJSON, err := cfg.ToJSON()
	if err != nil {
		return nil, err
	}
	t.AuthPolicy = authJSON
	t.PasswordPolicy = pwJSON
	t.LoginPolicy = loginJSON
	t.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, t); err != nil {
		return nil, err
	}
	// 策略变更：业务字段落库后原子递增版本 + 广播 policy.changed，触发各 auth
	// 实例重载快照与 L1 缓存失效。此前 t.PolicyVersion++ 是读-改-写（会回退并发
	// 递增），且注释谎称发 MQ 实际未发——现由 bumpVersion 统一收口。
	if _, err := s.bumpVersion(ctx, id); err != nil {
		return nil, err
	}
	return &cfg, nil
}

type TenantCreateInput struct {
	Code        string `json:"code"`
	Name        string `json:"name"`
	Domain      string `json:"domain,omitempty"`
	Region      string `json:"region,omitempty"`
	StorageMode string `json:"storage_mode,omitempty"`
}

type TenantUpdateInput struct {
	Name   *string `json:"name,omitempty"`
	Domain *string `json:"domain,omitempty"`
	Status *string `json:"status,omitempty"`
	Region *string `json:"region,omitempty"`
}
