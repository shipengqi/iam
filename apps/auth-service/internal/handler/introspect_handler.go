package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authz"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// IntrospectInput 是集中式策略判定的请求体。身份不传 userID——由 token 解析，不可伪造。
// TenantID 是调用方（资源服务器）自身的租户，配合 Basic 凭证定位调用方 client。
// Audience 是 OAuth 受众（须在调用方已登记 resource_audiences 内）；缺省时回退到 Resource。
type IntrospectInput struct {
	TenantID           string            `json:"tenant_id"`
	Token              string            `json:"token"`
	Audience           string            `json:"audience,omitempty"`
	Resource           string            `json:"resource"`
	Action             string            `json:"action"`
	OrgID              string            `json:"org_id"`
	Attrs              map[string]string `json:"attrs"`
	PermissionResource string            `json:"permission_resource,omitempty"`
	PermissionAction   string            `json:"permission_action,omitempty"`
	// DPoP / DPoPMethod / DPoPURL 是资源端为 DPoP-bound token 出示的持有证明。
	// 普通 bearer token 不需要；DPoP-bound token 缺失或校验失败一律 401。
	DPoP       string `json:"dpop,omitempty"`
	DPoPMethod string `json:"dpop_method,omitempty"`
	DPoPURL    string `json:"dpop_url,omitempty"`
}

// introspectionResponse 是 RFC 7662 §2.2 的顶层响应，不套平台 envelope。
// 无效/过期/撤销/audience 不符统一返回 active:false，不泄漏判定细节。
type introspectionResponse struct {
	Active        bool     `json:"active"`
	Scope         string   `json:"scope,omitempty"`
	ClientID      string   `json:"client_id,omitempty"`
	Subject       string   `json:"sub,omitempty"`
	Expires       int64    `json:"exp,omitempty"`
	IssuedAt      int64    `json:"iat,omitempty"`
	Audience      string   `json:"aud,omitempty"`
	Issuer        string   `json:"iss,omitempty"`
	TokenType     string   `json:"token_type,omitempty"`
	Permissions   []string `json:"permissions,omitempty"`
	ActorType     string   `json:"actor_type,omitempty"`
	TenantID      string   `json:"tid,omitempty"`
	PolicyVersion int64    `json:"pv,omitempty"`
	JTI           string   `json:"jti,omitempty"`
}

func writeIntrospection(w http.ResponseWriter, resp introspectionResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error": code, "error_description": description,
	})
}

func isStateUnavailableError(err error) bool {
	if errors.Is(err, oidc.ErrRevocationUnavailable) {
		return true
	}
	var apiErr *response.APIError
	return errors.As(err, &apiErr) && apiErr.HTTPStatus >= 500
}

// rfcIntrospect 是 RFC 7662 introspection 端点。调用方用 client_secret_basic
// 认证；被检查的 token 只在 form body 中传递。标准响应只有 active:true 的
// token 元数据，资源判定请走 /oauth2/authorize-check。
func (r *OIDCRouter) rfcIntrospect(c *gin.Context) {
	c.Writer.Header().Set("Cache-Control", "no-store")
	inactive := introspectionResponse{Active: false}
	if err := c.Request.ParseForm(); err != nil {
		writeIntrospection(c.Writer, inactive)
		return
	}
	// 调用方认证先于 token 校验：401 只表示调用方未认证，不泄漏 token 状态。
	// 按 RFC 6749 §2.3.1 对 Basic 凭据做 URL 解码，与 SDK/token/PAR 保持一致。
	clientID, secret, ok, decodeErr := parseBasicClientAuth(c.Request)
	if !ok || decodeErr != nil {
		writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server credentials required")
		return
	}
	token := strings.TrimSpace(c.PostForm("token"))
	if token == "" {
		writeIntrospection(c.Writer, inactive)
		return
	}
	if hint := strings.TrimSpace(c.PostForm("token_type_hint")); hint != "" && !strings.EqualFold(hint, "access_token") {
		writeIntrospection(c.Writer, inactive)
		return
	}
	// per-tenant 路由从路径取租户；根路由优先用显式 tenant_id，最后才用
	// token 的未验签 tid 作为索引提示。提示只用于选租户查 client/密钥，
	// 不能绕过 Basic 认证或 token 验签。
	tenantID := r.surface.TenantID(c.Request)
	if tenantID == "" {
		tenantID = strings.TrimSpace(c.PostForm("tenant_id"))
	}
	if tenantID == "" {
		if hinted, err := oidc.UnverifiedTenantID(token); err == nil {
			tenantID = hinted
		}
	}
	if tenantID == "" {
		writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "tenant is required")
		return
	}
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(c.Request.Context()))
	caller, err := r.clientAuth.Authenticate(ctx, tenantID, clientID, "client_secret_basic", secret, oidc.ClientAuthPolicy{ConfidentialOnly: true})
	if err != nil {
		if errors.Is(err, oidc.ErrClientAuthFailed) {
			writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server authentication failed")
			return
		}
		writeOAuthError(c.Writer, http.StatusServiceUnavailable, "temporarily_unavailable", "authoritative state unavailable")
		return
	}
	inspection := r.authorization.Introspect(ctx, authz.TokenInput{
		Token: token, TenantID: tenantID, AllowedAudiences: caller.ResourceAudiences,
		DPoP: c.GetHeader("DPoP"), DPoPMethod: c.PostForm("dpop_method"), DPoPURL: c.PostForm("dpop_url"),
	})
	if inspection.ErrorCode != "" {
		if inspection.ErrorCode == identity.ReasonStateUnavailable || isStateUnavailableError(inspection.Cause) {
			writeOAuthError(c.Writer, http.StatusServiceUnavailable, "temporarily_unavailable", "authoritative state unavailable")
		} else {
			writeIntrospection(c.Writer, inactive)
		}
		return
	}
	claims := inspection.Claims

	writeIntrospection(c.Writer, introspectionResponse{
		Active:        true,
		Scope:         claims.Scope,
		ClientID:      claims.ClientID,
		Subject:       claims.Subject,
		Expires:       claims.Expires,
		IssuedAt:      claims.IssuedAt,
		Audience:      claims.Audience,
		Issuer:        claims.Issuer,
		TokenType:     oidc.TokenTypeFor(claims.CNFJKT),
		Permissions:   scopecheck.BusinessCodes(claims.Scope),
		ActorType:     claims.ActorType,
		TenantID:      claims.TenantID,
		PolicyVersion: claims.PolicyVersion,
		JTI:           claims.JTI,
	})
}

// authorizeCheck 是集中式策略判定端点：输入 token + 资源 + 动作，输出
// allowed / 身份 / 角色。它与 gRPC Authorize 共用同一个决策器。
//
// 调用方租户是这次判定的唯一作用域，三条约束缺一不可：
//  1. 调用方只能判定自己登记 resource_audiences 内的 resource，未登记即无范围；
//  2. 被判定 token 的租户必须等于调用方租户；
//  3. 决策器必须按该租户判定，回传的租户事实也必须落在该租户内。
//
// 缺任一条，A 租户的资源服务器都能拿 B 租户的 token 取到 B 的 user_id、
// roles 与 policy_version。
func (r *OIDCRouter) authorizeCheck(c *gin.Context) {
	var in IntrospectInput
	if err := r.surface.DecodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if strings.TrimSpace(in.Token) == "" || strings.TrimSpace(in.Resource) == "" || strings.TrimSpace(in.Action) == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation,
			"token, resource and action are required", nil))
		return
	}
	clientID, secret, ok, decodeErr := parseBasicClientAuth(c.Request)
	if !ok || decodeErr != nil {
		writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server credentials required")
		return
	}
	tenantID := r.surface.TenantID(c.Request)
	if tenantID == "" {
		tenantID = strings.TrimSpace(in.TenantID)
	}
	// 请求级 memo 复用 credentialgate 与 tenantadmission 的权威状态读取，
	// 不跨请求缓存（ADR-0004/0005）。
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(c.Request.Context()))
	caller, err := r.clientAuth.Authenticate(ctx, tenantID, clientID, "client_secret_basic", secret, oidc.ClientAuthPolicy{ConfidentialOnly: true})
	if err != nil {
		if errors.Is(err, oidc.ErrClientAuthFailed) {
			writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server authentication failed")
			return
		}
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "client store unavailable", nil))
		return
	}
	result := r.authorization.Authorize(ctx, authz.Request{
		TokenInput: authz.TokenInput{Token: in.Token, TenantID: tenantID,
			Audience: strings.TrimSpace(in.Audience), AllowedAudiences: caller.ResourceAudiences,
			DPoP: in.DPoP, DPoPMethod: in.DPoPMethod, DPoPURL: in.DPoPURL},
		Resource: in.Resource, Action: strings.ToLower(in.Action), OrgID: in.OrgID, Attrs: in.Attrs,
		PermissionResource: in.PermissionResource, PermissionAction: in.PermissionAction,
	})
	switch result.ErrorCode {
	case authz.CodeAudienceDenied, identity.ReasonTenantMismatch:
		response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "token or audience is outside caller's scope", nil))
		return
	case identity.ReasonStateUnavailable:
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "authorization check failed", nil))
		return
	case "":
	default:
		writeOAuthError(c.Writer, http.StatusUnauthorized, result.ErrorCode, "token is not valid")
		return
	}
	response.OK(c.Writer, map[string]any{
		"allowed": result.Allowed, "user_id": result.UserID,
		"tenant_id": result.TenantID, "roles": result.Roles,
		"policy_version": result.PolicyVersion, "actor_type": result.ActorType,
	})
}
