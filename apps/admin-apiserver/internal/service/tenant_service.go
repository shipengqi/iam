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

// TenantService 处理租户业务逻辑。
type TenantService struct {
	repo repository.TenantRepository
}

func NewTenantService(repo repository.TenantRepository) *TenantService {
	return &TenantService{repo: repo}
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
	if offset < 0 || limit <= 0 || limit > 100 {
		return nil, response.NewAPIError(response.CodeValidation, "invalid pagination", map[string]int{
			"offset": offset, "limit": limit,
		})
	}
	return s.repo.List(ctx, offset, limit)
}

// Update 更新租户基础字段。地域是准入语义：仅当地域真正变化时递增 policy_version，
// 让 auth 侧的 version 对账立即重载并重新判定；name/status/domain 变化不递增，
// 避免无谓的全量配置重载。
func (s *TenantService) Update(ctx context.Context, id string, input TenantUpdateInput) (*domain.Tenant, error) {
	t, err := s.repo.GetByID(ctx, id)
	if err == repository.ErrNotFound {
		return nil, response.NewAPIError(response.CodeNotFound, "tenant not found", nil)
	}
	if err != nil {
		return nil, err
	}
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
			// 地域变化必须递增版本：这是 auth 准入缓存失效的主要手段。
			// 生效延迟 = 下一次 Admit 的 version 查询间隔；对账失败退化到 30s TTL（最终一致）。
			t.PolicyVersion++
		}
	}
	if input.Status != nil {
		if *input.Status != "active" && *input.Status != "suspended" {
			return nil, response.NewAPIError(response.CodeValidation, "invalid status", nil)
		}
		t.Status = *input.Status
	}
	t.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, t); err != nil {
		return nil, err
	}
	return t, nil
}

func (s *TenantService) Delete(ctx context.Context, id string) error {
	if _, err := s.repo.GetByID(ctx, id); err == repository.ErrNotFound {
		return response.NewAPIError(response.CodeNotFound, "tenant not found", nil)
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
	t.PolicyVersion++ // 策略变更递增，触发 MQ 广播与 L1 缓存失效
	t.UpdatedAt = time.Now().UTC()
	if err := s.repo.Update(ctx, t); err != nil {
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
