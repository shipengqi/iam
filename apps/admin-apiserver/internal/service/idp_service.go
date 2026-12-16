package service

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// idpConfigMask 是读到客户端时替换敏感键的占位符；回传该值时视为「未修改」。
const idpConfigMask = "••••"

// sensitiveIdPConfigKeys 是需要掩码的配置键，与 domain.IdPConfig 的 JSON 字段名一致。
var sensitiveIdPConfigKeys = map[string]struct{}{
	"client_secret": {}, // oidc / github
	"app_secret":    {}, // wechat_mp / wechat_web
	"private_key":   {}, // alipay
	"password":      {},
	"bind_password": {}, // ldap
	"secret":        {},
}

func isSensitiveIdPConfigKey(key string) bool {
	_, ok := sensitiveIdPConfigKeys[key]
	return ok
}

// maskIdPConfig 返回配置的掩码视图：敏感键的值替换为占位符，其余原样保留。
func maskIdPConfig(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return raw, nil
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return "", err
	}
	maskConfigSecrets(cfg)
	out, err := json.Marshal(cfg)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func maskConfigSecrets(cfg map[string]any) {
	for key, value := range cfg {
		switch v := value.(type) {
		case map[string]any:
			maskConfigSecrets(v)
		case string:
			if isSensitiveIdPConfigKey(key) && v != "" {
				cfg[key] = idpConfigMask
			}
		}
	}
}

// mergeIdPConfig 以库中明文配置（仓储已解密，这里不再解密）为底，对客户端回传的
// 配置做递归深合并。敏感键的语义：掩码或空串视为「未修改」，非空新值才覆盖；
// 非敏感键按 incoming 更新，空串表示显式清空。这样只回传 issuer 等精简配置时
// 不会静默丢失联邦登录凭据。
func mergeIdPConfig(incoming, existing string) (string, error) {
	var in map[string]any
	if err := json.Unmarshal([]byte(incoming), &in); err != nil {
		return "", err
	}
	var base map[string]any
	if strings.TrimSpace(existing) != "" {
		if err := json.Unmarshal([]byte(existing), &base); err != nil {
			return "", err
		}
	}
	merged, err := json.Marshal(mergeIdPConfigMaps(base, in))
	if err != nil {
		return "", err
	}
	return string(merged), nil
}

// mergeIdPConfigMaps 通用递归合并：任意层级的对象都逐键合并，数组与标量整体替换。
func mergeIdPConfigMaps(base, incoming map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(incoming))
	for key, value := range base {
		out[key] = value
	}
	for key, value := range incoming {
		if sub, ok := value.(map[string]any); ok {
			baseSub, _ := base[key].(map[string]any)
			out[key] = mergeIdPConfigMaps(baseSub, sub)
			continue
		}
		if isSensitiveIdPConfigKey(key) {
			if str, ok := value.(string); ok && (str == idpConfigMask || str == "") {
				if previous, ok := base[key].(string); ok {
					out[key] = previous
				} else {
					delete(out, key) // 不要落库掩码占位符
				}
				continue
			}
		}
		out[key] = value
	}
	return out
}

// sameIdPConfig 比较两份明文配置语义是否相同（忽略空白与键顺序，jsonb 列会归一化）。
func sameIdPConfig(a, b string) bool {
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// IdPCreateInput / IdPUpdateInput 是外部身份源写端点的解码目标。
type IdPCreateInput struct {
	Key    string          `json:"key"`
	Type   string          `json:"type"`
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config"`
}

type IdPUpdateInput struct {
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config"`
	Status string          `json:"status"`
}

// IdPService 负责外部身份源的唯一性校验、配置规范化/掩码与仓储调用。
type IdPService struct {
	repo repository.IdentityProviderRepository
}

func NewIdPService(repo repository.IdentityProviderRepository) *IdPService {
	return &IdPService{repo: repo}
}

// Create 校验 provider key/type/config 并生成 ID 与时间戳；重复 key 返回 409。
func (s *IdPService) Create(ctx context.Context, in IdPCreateInput) (*domain.IdentityProvider, error) {
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	key := strings.TrimSpace(in.Key)
	provider := &domain.IdentityProvider{
		ID: newID("idp"), TenantID: tenantID,
		Key: key, Type: in.Type, Name: in.Name, Config: string(in.Config),
		Status: "active", CreatedAt: now, UpdatedAt: now,
	}
	if provider.Name == "" {
		provider.Name = provider.Key
	}
	if apiErr := validateProvider(provider); apiErr != nil {
		return nil, apiErr
	}
	if existing, err := s.repo.Get(ctx, key); err == nil && existing != nil {
		return nil, response.NewAPIError(response.CodeConflict, "provider key already exists", nil)
	} else if err != nil && !errors.Is(err, repository.ErrNotFound) {
		return nil, err
	}
	// 加密与 JSONB 序列化在仓储内完成；此处只传明文配置。
	if err := s.repo.Create(ctx, provider); err != nil {
		return nil, err
	}
	return maskedProvider(provider)
}

// Get 返回掩码视图，供受控身份映射读取发行者/目录标识。
func (s *IdPService) Get(ctx context.Context, key string) (*domain.IdentityProvider, error) {
	provider, err := s.repo.Get(ctx, key)
	if err != nil {
		return nil, mapNotFound(err, "provider not found")
	}
	return maskedProvider(provider)
}

// List 返回掩码视图：仓储已解密，但对外不吐敏感值。
func (s *IdPService) List(ctx context.Context) ([]domain.IdentityProvider, error) {
	providers, err := s.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.IdentityProvider, len(providers))
	for i := range providers {
		masked, err := maskedProvider(&providers[i])
		if err != nil {
			return nil, err
		}
		out[i] = *masked
	}
	return out, nil
}

// Update 合并掩码配置、校验后写入；配置未变时不重写，避免密文无谓轮换。
func (s *IdPService) Update(ctx context.Context, key string, in IdPUpdateInput) error {
	config := ""
	if len(in.Config) > 0 {
		existing, err := s.repo.Get(ctx, key)
		if err != nil {
			return mapNotFound(err, "provider not found")
		}
		merged, err := mergeIdPConfig(string(in.Config), existing.Config)
		if err != nil {
			return response.NewAPIError(response.CodeValidation, "invalid provider config", nil)
		}
		provider := *existing
		provider.Config = merged
		if apiErr := validateProvider(&provider); apiErr != nil {
			return apiErr
		}
		if !sameIdPConfig(merged, existing.Config) {
			config = merged
		}
	}
	if in.Status != "" && in.Status != "active" && in.Status != "disabled" {
		return response.NewAPIError(response.CodeValidation, "invalid status", nil)
	}
	return mapNotFound(s.repo.Update(ctx, key, in.Name, config, in.Status), "provider not found")
}

func (s *IdPService) Delete(ctx context.Context, key string) error {
	return mapNotFound(s.repo.Delete(ctx, key), "provider not found")
}

// maskedProvider 返回配置已掩码的副本，避免敏感值随响应回吐。
func maskedProvider(provider *domain.IdentityProvider) (*domain.IdentityProvider, error) {
	masked := *provider
	config, err := maskIdPConfig(provider.Config)
	if err != nil {
		return nil, err
	}
	masked.Config = config
	return &masked, nil
}

func validateProvider(provider *domain.IdentityProvider) *response.APIError {
	key := strings.TrimSpace(provider.Key)
	if key == "" || strings.ContainsAny(key, "/?&# ") {
		return response.NewAPIError(response.CodeValidation, "invalid provider key", nil)
	}
	switch provider.Type {
	case "oidc", "github", "saml", "cas", "ldap", "wechat_mp", "wechat_web", "alipay":
	default:
		return response.NewAPIError(response.CodeValidation, "unsupported provider type", nil)
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		return response.NewAPIError(response.CodeValidation, "invalid provider config", nil)
	}
	// 所有会出网的地址在写入时就收紧，不依赖 auth-service 端的运行时兜底。
	if apiErr := validateIdPProviderURLs(provider.Type, cfg); apiErr != nil {
		return apiErr
	}
	switch provider.Type {
	case "oidc":
		if cfg.OIDC == nil || cfg.OIDC.Issuer == "" || cfg.OIDC.ClientID == "" {
			return response.NewAPIError(response.CodeValidation, "oidc issuer and client_id are required", nil)
		}
	case "github":
		if cfg.GitHub == nil || cfg.GitHub.ClientID == "" {
			return response.NewAPIError(response.CodeValidation, "github client_id is required", nil)
		}
	case "saml":
		if cfg.SAML == nil || cfg.SAML.MetadataXML == "" {
			return response.NewAPIError(response.CodeValidation, "saml metadata_xml is required", nil)
		}
	case "cas":
		if cfg.CAS == nil || cfg.CAS.BaseURL == "" {
			return response.NewAPIError(response.CodeValidation, "cas base_url is required", nil)
		}
	case "ldap":
		if cfg.LDAP == nil || cfg.LDAP.URL == "" || cfg.LDAP.BaseDN == "" {
			return response.NewAPIError(response.CodeValidation, "ldap url and base_dn are required", nil)
		}
	case "wechat_mp":
		if cfg.WeChatMP == nil || cfg.WeChatMP.AppID == "" || cfg.WeChatMP.AppSecret == "" {
			return response.NewAPIError(response.CodeValidation, "wechat_mp app_id and app_secret are required", nil)
		}
	case "wechat_web":
		if cfg.WeChatWeb == nil || cfg.WeChatWeb.AppID == "" || cfg.WeChatWeb.AppSecret == "" {
			return response.NewAPIError(response.CodeValidation, "wechat_web app_id and app_secret are required", nil)
		}
	case "alipay":
		if cfg.Alipay == nil || cfg.Alipay.AppID == "" || cfg.Alipay.PrivateKey == "" {
			return response.NewAPIError(response.CodeValidation, "alipay app_id and private_key are required", nil)
		}
		if apiErr := validateAlipayCertificates(cfg.Alipay); apiErr != nil {
			return apiErr
		}
	}
	return nil
}
