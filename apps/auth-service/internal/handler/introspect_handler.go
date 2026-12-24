package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

// Introspector 是 HTTP 端点所需的决策 seam。
// 生产由本进程的 grpcserver.Server 实现——与 gRPC Authorize 共用同一份逻辑，
// 避免 HTTP 与 gRPC 两条路径给出不同结论。
type Introspector interface {
	Authorize(ctx context.Context, req *authpb.AuthorizeRequest) (*authpb.AuthorizeResponse, error)
}

// audienceIntrospector 允许判定器使用调用方已校验的 OAuth audience 验签，
// 避免把第三方资源服务器的自定义 audience token 误用 AUTH_RESOURCE_AUDIENCE 验签。
type audienceIntrospector interface {
	AuthorizeForAudience(ctx context.Context, req *authpb.AuthorizeRequest, audience string) (*authpb.AuthorizeResponse, error)
}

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

// audienceInScope 报告 token 的任一 audience 是否落在调用方登记的范围内。
// 调用方登记多个 audience 时只需一次交集判定，不需要为每个 audience 重做验签。
func audienceInScope(registered, tokenAudiences []string) bool {
	for _, audience := range tokenAudiences {
		if slices.Contains(registered, audience) {
			return true
		}
	}
	return false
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
	caller, err := r.introspectAuth.Authenticate(ctx, tenantID, clientID, secret)
	if err != nil {
		if errors.Is(err, ErrIntrospectCallerDenied) {
			writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server authentication failed")
			return
		}
		writeOAuthError(c.Writer, http.StatusServiceUnavailable, "temporarily_unavailable", "authoritative state unavailable")
		return
	}
	// 调用方只能 introspect 自己登记的 audience 的 token；没有登记时无权限。
	if len(caller.ResourceAudiences) == 0 {
		writeIntrospection(c.Writer, inactive)
		return
	}
	// 验签只做一次：调用方登记多个 audience 时逐个重试会把同一份 RSA 验签
	// 重复 N 次，而 audience 归属在已验签的 claims 上判定结论完全相同。
	claims, err := r.keys.VerifyAccessTokenAnyAudience(ctx, token)
	if err != nil {
		if isStateUnavailableError(err) {
			writeOAuthError(c.Writer, http.StatusServiceUnavailable, "temporarily_unavailable", "authoritative state unavailable")
			return
		}
		writeIntrospection(c.Writer, inactive)
		return
	}
	if !audienceInScope(caller.ResourceAudiences, claims.Audiences) || claims.TenantID != tenantID {
		writeIntrospection(c.Writer, inactive)
		return
	}

	// DPoP-bound token 的持有证明复用统一的 verifyDPoPBinding；introspect 按
	// RFC 7662 把所有 token/证明失败映射为 200 active:false。
	if err := verifyDPoPBinding(ctx, r.dpopVerify, claims.CNFJKT, c.GetHeader("DPoP"),
		c.PostForm("dpop_method"), c.PostForm("dpop_url"), token); err != nil {
		writeIntrospection(c.Writer, inactive)
		return
	}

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
	// 请求级 memo：本端点会依次调用 VerifyAccessToken（DPoP/租户校验）与
	// Authorize（策略判定），同一请求内复用 credentialgate 与 tenantadmission
	// 结果，不跨请求缓存（ADR-0004/0005）。
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(c.Request.Context()))
	caller, err := r.introspectAuth.Authenticate(ctx, tenantID, clientID, secret)
	if err != nil {
		if errors.Is(err, ErrIntrospectCallerDenied) {
			writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server authentication failed")
			return
		}
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "client store unavailable", nil))
		return
	}
	// 调用方只能判定自己登记 resource_audiences 内的 audience；没有登记就是没有
	// 判定范围，与 rfcIntrospect 同一条规则。audience 与 RBAC resource 分离后，
	// 第三方资源端可以用已验证域名作为 audience，同时传路由模板或权限码作为 resource。
	audience := strings.TrimSpace(in.Audience)
	if audience == "" {
		audience = strings.TrimSpace(in.Resource)
	}
	if len(caller.ResourceAudiences) == 0 || !slices.Contains(caller.ResourceAudiences, audience) {
		response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden,
			"resource not in caller's introspection scope", nil))
		return
	}
	// DPoP 持有证明复用统一的 verifyDPoPBinding，保留本端点 401 invalid_dpop_proof 语义。
	claims, claimsErr := r.keys.VerifyAccessToken(ctx, in.Token, audience)
	if claimsErr == nil {
		if dpopErr := verifyDPoPBinding(ctx, r.dpopVerify, claims.CNFJKT, in.DPoP, in.DPoPMethod, in.DPoPURL, in.Token); dpopErr != nil {
			writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_dpop_proof", dpopErr.Error())
			return
		}
	} else if strings.TrimSpace(in.DPoP) != "" {
		writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_dpop_proof", errDPoPUnexpectedProof.Error())
		return
	}
	// token 的租户必须就是调用方租户。验签成功时在这里直接拒绝，不让跨租户
	// token 走到决策器；验签失败时 claims 不可信，由下面的 TenantId 钉死让
	// 决策器用同一个租户再判一次（identity.Resolve 会给出 TENANT_MISMATCH）。
	if claimsErr == nil && claims.TenantID != tenantID {
		response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden,
			"token does not belong to caller's tenant", nil))
		return
	}
	authReq := &authpb.AuthorizeRequest{
		Token:              in.Token,
		TenantId:           tenantID,
		Resource:           in.Resource,
		Action:             strings.ToLower(in.Action),
		OrgId:              in.OrgID,
		Attrs:              in.Attrs,
		PermissionResource: strings.TrimSpace(in.PermissionResource),
		PermissionAction:   strings.TrimSpace(in.PermissionAction),
	}
	var resp *authpb.AuthorizeResponse
	if scoped, ok := r.introspector.(audienceIntrospector); ok {
		resp, err = scoped.AuthorizeForAudience(ctx, authReq, audience)
	} else {
		resp, err = r.introspector.Authorize(ctx, authReq)
	}
	if err != nil || resp == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"authorization check failed", nil))
		return
	}
	if resp.GetErrorCode() != "" {
		writeOAuthError(c.Writer, http.StatusUnauthorized, resp.GetErrorCode(), "token is not valid")
		return
	}
	// 决策器回传的租户事实也必须落在调用方租户内：TenantId 是判定作用域，
	// IdentityTenantId 是身份所属域。任一越界都说明这次结论属于另一个租户，
	// user_id / roles / policy_version 不能回传。
	tenant, identityTenant := resp.GetTenantId(), resp.GetIdentityTenantId()
	if (tenant != "" && tenant != tenantID) || (identityTenant != "" && identityTenant != tenantID) {
		response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden,
			"authorization result is outside caller's tenant", nil))
		return
	}
	response.OK(c.Writer, map[string]any{
		"allowed": resp.GetAllowed(), "user_id": resp.GetUserId(),
		"tenant_id": resp.GetTenantId(), "roles": resp.GetRoles(),
		"policy_version": resp.GetPolicyVersion(), "actor_type": resp.GetActorType(),
	})
}
