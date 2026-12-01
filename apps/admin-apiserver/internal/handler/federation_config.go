package handler

import (
	"context"
	"errors"
	"strings"

	"github.com/gin-gonic/gin"
	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// WithFederationConfig 注入外部 IdP 与 SCIM Token 仓储。
func WithFederationConfig(idps repository.IdentityProviderRepository, tokens repository.SCIMTokenRepository) RouterOption {
	return func(r *Router) {
		r.idpRepo = idps
		r.tokenRepo = tokens
	}
}

func (r *Router) requireIdP(c *gin.Context) bool {
	if r.idpSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "identity provider repository not configured", nil))
		return false
	}
	return true
}

func (r *Router) requireSCIMToken(c *gin.Context) bool {
	if r.scimTokenSvc == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "SCIM token repository not configured", nil))
		return false
	}
	return true
}

func (r *Router) createIdP(c *gin.Context) {
	if !r.requireIdP(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in service.IdPCreateInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	provider, err := r.idpSvc.Create(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.Created(c.Writer, provider)
}

func (r *Router) listIdPs(c *gin.Context) {
	if !r.requireIdP(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	providers, err := r.idpSvc.List(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"providers": providers})
}

func (r *Router) updateIdP(c *gin.Context) {
	if !r.requireIdP(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in service.IdPUpdateInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.idpSvc.Update(ctx, c.Param("key"), in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "updated"})
}

func (r *Router) deleteIdP(c *gin.Context) {
	if !r.requireIdP(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.idpSvc.Delete(ctx, c.Param("key")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "deleted"})
}

// identityMappingInput 的管理性声明只作为资料与显式来源断言；
// 绑定键始终由配置的发行者/目录标识 + subject 计算，不接收 namespace 字段。
type identityMappingInput struct {
	UserID        string            `json:"user_id"`
	ProviderKey   string            `json:"provider_key"`
	Subject       string            `json:"subject"`
	Email         string            `json:"email,omitempty"`
	Phone         string            `json:"phone,omitempty"`
	DisplayName   string            `json:"display_name,omitempty"`
	Claims        map[string]string `json:"claims,omitempty"`
	EmailVerified bool              `json:"email_verified,omitempty"`
	PhoneVerified bool              `json:"phone_verified,omitempty"`
}

func identityMappingError(err error) *response.APIError {
	switch {
	case errors.Is(err, fedbinding.ErrMappingDenied):
		return response.NewAPIError(response.CodeForbidden, "identity mapping actor is missing", nil)
	case errors.Is(err, fedbinding.ErrLinkConflict):
		return response.NewAPIError(response.CodeConflict, "identity is bound to another account", nil)
	case errors.Is(err, fedbinding.ErrAccountNotActive):
		return response.NewAPIError(response.CodeNotFound, "account is not active", nil)
	case errors.Is(err, fedbinding.ErrSubjectInvalid), errors.Is(err, fedbinding.ErrSourceInvalid):
		return response.NewAPIError(response.CodeValidation, "invalid identity mapping source or subject", nil)
	}
	var apiErr *response.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	return response.NewAPIError(response.CodeStateUnavailable, "identity mapping temporarily unavailable", nil)
}

func (r *Router) createIdentityMapping(c *gin.Context) {
	if r.identityMappings == nil || r.idpRepo == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"identity mapping service is not configured", nil))
		return
	}
	ctx, apiErr := r.tenantContext(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	var in identityMappingInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	provider, err := r.idpRepo.Get(ctx, in.ProviderKey)
	if err != nil {
		response.Fail(c.Writer, identityMappingError(err))
		return
	}
	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "invalid identity provider config", nil))
		return
	}
	namespace, err := fedbinding.Namespace(provider.Type, cfg)
	if err != nil {
		response.Fail(c.Writer, identityMappingError(err))
		return
	}
	actorID := c.GetString(adminauth.CtxUserID)
	if strings.TrimSpace(actorID) == "" {
		// 没有已验证的管理主体时，即使 writer 是测试替身也不允许写映射。
		response.Fail(c.Writer, identityMappingError(fedbinding.ErrMappingDenied))
		return
	}
	ident := &domain.FederatedIdentity{
		Subject: in.Subject, Email: in.Email, Phone: in.Phone,
		DisplayName: in.DisplayName, Claims: in.Claims,
	}
	src := fedbinding.Source{
		Namespace: namespace, ProviderKey: in.ProviderKey, ProviderType: provider.Type,
		Subject: in.Subject, VerifiedEmail: in.EmailVerified, VerifiedPhone: in.PhoneVerified,
	}
	if err := r.identityMappings.Prebind(ctx, tenantIDFromContext(ctx), actorID, in.UserID, src, ident); err != nil {
		response.Fail(c.Writer, identityMappingError(err))
		return
	}
	response.Created(c.Writer, map[string]any{
		"user_id": in.UserID, "provider_key": in.ProviderKey,
		"source_namespace": namespace, "subject": in.Subject,
	})
}

// tenantIDFromContext 只用于响应投影；授权判定仍由路由中间件和仓储的租户句柄完成。
func tenantIDFromContext(ctx context.Context) string {
	tid, _ := domain.TenantIDFromContext(ctx)
	return tid
}

func (r *Router) createSCIMToken(c *gin.Context) {
	if !r.requireSCIMToken(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	var in service.SCIMTokenCreateInput
	if err := decodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	record, token, err := r.scimTokenSvc.Create(ctx, in)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	// 明文 Token 仅此一次返回。
	response.Created(c.Writer, map[string]any{
		"id": record.ID, "name": record.Name, "user_id": record.UserID,
		"prefix": record.Prefix, "token": token,
	})
}

func (r *Router) listSCIMTokens(c *gin.Context) {
	if !r.requireSCIMToken(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	tokens, err := r.scimTokenSvc.List(ctx)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"tokens": tokens})
}

func (r *Router) revokeSCIMToken(c *gin.Context) {
	if !r.requireSCIMToken(c) {
		return
	}
	ctx, err := r.tenantContext(c.Request)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if err := r.scimTokenSvc.Revoke(ctx, c.Param("id")); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]string{"message": "revoked"})
}
