package handler

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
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

// mergeIdPConfig 把客户端回传的配置覆盖到库中明文配置上，掩码值保持原值不变。
func mergeIdPConfig(incoming, existing string) (string, error) {
	var in map[string]any
	if err := json.Unmarshal([]byte(incoming), &in); err != nil {
		return "", err
	}
	var base map[string]any
	if strings.TrimSpace(existing) != "" {
		_ = json.Unmarshal([]byte(existing), &base)
	}
	restoreMaskedSecrets(in, base)
	out, err := json.Marshal(in)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func restoreMaskedSecrets(in, base map[string]any) {
	for key, value := range in {
		switch v := value.(type) {
		case map[string]any:
			sub, _ := base[key].(map[string]any)
			restoreMaskedSecrets(v, sub)
		case string:
			if !isSensitiveIdPConfigKey(key) || v != idpConfigMask {
				continue
			}
			previous, _ := base[key].(string)
			in[key] = previous
		}
	}
}

// sameIdPConfig 比较两份明文配置语义是否相同（忽略空白与键顺序，jsonb 列会归一化）。
func sameIdPConfig(a, b string) bool {
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// WithFederationConfig 注入外部 IdP 与 SCIM Token 仓储。
func WithFederationConfig(idps repository.IdentityProviderRepository, tokens repository.SCIMTokenRepository) RouterOption {
	return func(r *Router) {
		r.idpRepo = idps
		r.tokenRepo = tokens
	}
}

func tenantFromContext(ctx context.Context) string {
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid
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
		if cfg.Alipay.AlipayPublicKey == "" && cfg.Alipay.AlipayPublicCertPath == "" {
			return response.NewAPIError(response.CodeValidation, "alipay public key or public cert path is required", nil)
		}
	}
	return nil
}

func (r *Router) createIdP(c *gin.Context) {
	if r.idpRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "identity provider repository not configured", nil))
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in struct {
		Key    string          `json:"key"`
		Type   string          `json:"type"`
		Name   string          `json:"name"`
		Config json.RawMessage `json:"config"`
	}
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	provider := &domain.IdentityProvider{
		ID: "idp_" + randomToken(12), TenantID: tenantFromContext(ctx),
		Key: in.Key, Type: in.Type, Name: in.Name, Config: string(in.Config),
		Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if provider.Name == "" {
		provider.Name = provider.Key
	}
	if apiErr := validateProvider(provider); apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	// 加密与 JSONB 序列化在仓储内完成；此处只传明文配置。
	if err := r.idpRepo.Create(ctx, provider); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	masked, err := maskedProvider(provider)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, masked)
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

func (r *Router) listIdPs(c *gin.Context) {
	if r.idpRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "identity provider repository not configured", nil))
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	providers, err := r.idpRepo.List(ctx, tenantFromContext(ctx))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	// 仓储已解密，但对外只给掩码视图。
	out := make([]domain.IdentityProvider, len(providers))
	for i := range providers {
		masked, err := maskedProvider(&providers[i])
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		out[i] = *masked
	}
	response.OK(c.Writer, map[string]any{"providers": out})
}

func (r *Router) updateIdP(c *gin.Context) {
	if r.idpRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "identity provider repository not configured", nil))
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in struct {
		Name   string          `json:"name"`
		Config json.RawMessage `json:"config"`
		Status string          `json:"status"`
	}
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	config := ""
	if len(in.Config) > 0 {
		existing, err := r.idpRepo.Get(ctx, tenantFromContext(ctx), c.Param("key"))
		if err != nil {
			response.Fail(c.Writer, err)
			return
		}
		merged, err := mergeIdPConfig(string(in.Config), existing.Config)
		if err != nil {
			response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "invalid provider config", nil))
			return
		}
		provider := *existing
		provider.Config = merged
		if apiErr := validateProvider(&provider); apiErr != nil {
			response.Fail(c.Writer, apiErr)
			return
		}
		// 回传的掩码值与库中一致时不重写配置，避免密文无谓轮换。
		if !sameIdPConfig(merged, existing.Config) {
			config = merged
		}
	}
	if in.Status != "" && in.Status != "active" && in.Status != "disabled" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "invalid status", nil))
		return
	}
	if err := r.idpRepo.Update(ctx, tenantFromContext(ctx), c.Param("key"), in.Name, config, in.Status); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "updated"})
}

func (r *Router) deleteIdP(c *gin.Context) {
	if r.idpRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "identity provider repository not configured", nil))
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.idpRepo.Delete(ctx, tenantFromContext(ctx), c.Param("key")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "deleted"})
}

func randomToken(bytes int) string {
	buf := make([]byte, bytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func (r *Router) createSCIMToken(c *gin.Context) {
	if r.tokenRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "SCIM token repository not configured", nil))
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in struct {
		Name   string `json:"name"`
		UserID string `json:"user_id"`
	}
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if in.Name == "" {
		in.Name = "scim-token"
	}
	// 主体优先取请求体，其次取已认证上下文；Token 必须绑定到具体用户才能支持 /Me。
	subject := strings.TrimSpace(in.UserID)
	if subject == "" {
		subject, _ = domain.UserIDFromContext(ctx)
	}
	if subject == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "user_id is required for SCIM token", nil))
		return
	}
	if _, err := r.userSvc.Get(ctx, subject); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	token := randomToken(32)
	sum := sha256.Sum256([]byte(token))
	record := &domain.SCIMToken{
		ID: "scimt_" + randomToken(12), TenantID: tenantFromContext(ctx),
		Name: in.Name, UserID: &subject, Prefix: token[:8], TokenHash: hex.EncodeToString(sum[:]),
		CreatedAt: time.Now().UTC(),
	}
	if err := r.tokenRepo.Create(ctx, record); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	// 明文 Token 仅此一次返回。
	response.Created(c.Writer, map[string]any{"id": record.ID, "name": record.Name, "user_id": record.UserID, "prefix": record.Prefix, "token": token})
}

func (r *Router) listSCIMTokens(c *gin.Context) {
	if r.tokenRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "SCIM token repository not configured", nil))
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	tokens, err := r.tokenRepo.List(ctx, tenantFromContext(ctx))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"tokens": tokens})
}

func (r *Router) revokeSCIMToken(c *gin.Context) {
	if r.tokenRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "SCIM token repository not configured", nil))
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.tokenRepo.Revoke(ctx, tenantFromContext(ctx), c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "revoked"})
}
