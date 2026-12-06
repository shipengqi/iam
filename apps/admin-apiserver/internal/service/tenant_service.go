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

// TenantService validates intent; its repository commits data/version/events.
type TenantService struct{ repo repository.TenantRepository }

func NewTenantService(repo repository.TenantRepository) *TenantService {
	return &TenantService{repo: repo}
}

var (
	tenantCodeRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	tenantRegionRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

func normalizeTenantDomain(raw string) (string, error) {
	tenantDomain := domain.NormalizeTenantDomain(raw)
	if err := domain.ValidateTenantDomain(tenantDomain); err != nil {
		return "", response.NewAPIError(response.CodeValidation, "invalid tenant domain", map[string]string{
			"domain": "must be a DNS name without scheme, port or path",
		})
	}
	return tenantDomain, nil
}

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
		tenantDomain, err := normalizeTenantDomain(input.Domain)
		if err != nil {
			return nil, err
		}
		exists, err := s.repo.ExistsByDomain(ctx, tenantDomain, "")
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, response.NewAPIError(response.CodeConflict, "tenant domain already exists", nil)
		}
		t.Domain = tenantDomain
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

// Update 更新租户基础字段。哪些变化递增权威策略版本由 domain.TenantColumns
// 声明（状态、地域与三个策略 JSON 列）；这里只做输入归一与校验，
// 不重述版本规则。name/domain 等非策略列的变化不递增。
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
		tenantDomain := ""
		if strings.TrimSpace(*input.Domain) != "" {
			var err error
			tenantDomain, err = normalizeTenantDomain(*input.Domain)
			if err != nil {
				return nil, err
			}
			exists, err := s.repo.ExistsByDomain(ctx, tenantDomain, id)
			if err != nil {
				return nil, err
			}
			if exists {
				return nil, response.NewAPIError(response.CodeConflict, "tenant domain already exists", nil)
			}
		}
		t.Domain = tenantDomain
	}
	if input.Region != nil {
		region := strings.ToLower(strings.TrimSpace(*input.Region))
		if err := validateRegion(region); err != nil {
			return nil, err
		}
		if region != t.Region {
			t.Region = region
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

func (s *TenantService) Delete(ctx context.Context, id string) error { return s.repo.Delete(ctx, id) }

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

// UpdateConfig 全量替换租户策略：校验后写入三个 JSON 列，版本递增由仓储按
// domain.TenantColumns 的声明在 UoW 内完成，触发各实例重载。
// wire 形状与必填集合由 configwire 拥有；这里只处理领域归一化与合法性。
//
// 必须先 WithDefaults 再 Validate：调用方省略某个字段时 Go 会解出零值，
// 若直接校验，严格区间会把「未指定」误判成「非法值」而拒绝整个请求
// （旧版 console、SDK 与脚本在新增字段后都会踩到）。归一化也让落库的
// JSON 保持规范形态，读路径的 ParseTenantConfig 不必再兜底。
func (s *TenantService) UpdateConfig(ctx context.Context, id string, cfg domain.TenantConfig) (*domain.TenantConfig, error) {
	cfg = cfg.WithDefaults()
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
