package handler

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/scopecheck"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
)

// Introspector 是 HTTP 端点所需的决策 seam。
// 生产由本进程的 grpcserver.Server 实现——与 gRPC Authorize 共用同一份逻辑，
// 避免 HTTP 与 gRPC 两条路径给出不同结论。
type Introspector interface {
	Authorize(ctx context.Context, req *authpb.AuthorizeRequest) (*authpb.AuthorizeResponse, error)
}

// IntrospectInput 是集中式策略判定的请求体。身份不传 userID——由 token 解析，不可伪造。
// TenantID 是调用方（资源服务器）自身的租户，配合 Basic 凭证定位调用方 client。
type IntrospectInput struct {
	TenantID string            `json:"tenant_id"`
	Token    string            `json:"token"`
	Resource string            `json:"resource"`
	Action   string            `json:"action"`
	OrgID    string            `json:"org_id"`
	Attrs    map[string]string `json:"attrs"`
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
	clientID, secret, ok := c.Request.BasicAuth()
	if !ok {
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
	caller, err := r.introspectAuth.Authenticate(c.Request.Context(), tenantID, clientID, secret)
	if err != nil {
		writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server authentication failed")
		return
	}
	// 调用方只能 introspect 自己登记的 audience 的 token；没有登记时无权限。
	if len(caller.ResourceAudiences) == 0 {
		writeIntrospection(c.Writer, inactive)
		return
	}
	// 验签只做一次：调用方登记多个 audience 时逐个重试会把同一份 RSA 验签
	// 重复 N 次，而 audience 归属在已验签的 claims 上判定结论完全相同。
	claims, err := r.keys.VerifyAccessTokenAnyAudience(c.Request.Context(), token)
	if err != nil || !audienceInScope(caller.ResourceAudiences, claims.Audiences) || claims.TenantID != tenantID {
		writeIntrospection(c.Writer, inactive)
		return
	}

	// DPoP-bound token 的持有证明同样适用：缺少或证明无效一律 active:false。
	// introspect 的 401 只保留给调用方认证失败，不把 token 级错误伪装成 401。
	//
	// htu 不能拿本端点 URI 比对：持有证明是资源服务器在自己的资源请求上收到的，
	// 它的 htu/htm 指向资源服务器那一跳。因此由调用方用 dpop_method/dpop_url
	// 回传它实际校验过的方法与绝对 URL；缺任一项即无法绑定，按 fail-closed
	// 判为 inactive，不用「introspect 自己」这种必然对不上的目标降级通过。
	proof := strings.TrimSpace(c.GetHeader("DPoP"))
	if claims.CNFJKT != "" {
		method := strings.TrimSpace(c.PostForm("dpop_method"))
		uri := strings.TrimSpace(c.PostForm("dpop_url"))
		if proof == "" || r.dpopVerify == nil || method == "" || uri == "" {
			writeIntrospection(c.Writer, inactive)
			return
		}
		p, err := r.dpopVerify.Verify(c.Request.Context(), proof, method, uri, token)
		if err != nil || subtle.ConstantTimeCompare([]byte(claims.CNFJKT), []byte(p.JKT)) != 1 {
			writeIntrospection(c.Writer, inactive)
			return
		}
	} else if proof != "" {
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
	clientID, secret, ok := c.Request.BasicAuth()
	if !ok {
		writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server credentials required")
		return
	}
	tenantID := r.surface.TenantID(c.Request)
	if tenantID == "" {
		tenantID = strings.TrimSpace(in.TenantID)
	}
	caller, err := r.introspectAuth.Authenticate(c.Request.Context(), tenantID, clientID, secret)
	if err != nil {
		writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_client", "resource server authentication failed")
		return
	}
	// 调用方只能判定自己登记 resource_audiences 内的 resource；没有登记就是没有
	// 判定范围，与 rfcIntrospect 同一条规则。不能把「未登记」读成「全都能查」。
	if len(caller.ResourceAudiences) == 0 || !slices.Contains(caller.ResourceAudiences, in.Resource) {
		response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden,
			"resource not in caller's introspection scope", nil))
		return
	}
	// DPoP 持有证明：token 的 cnf.jkt 是唯一权威，证明存在与否都先解析 token。
	// DPoP-bound token 缺证明、证明无效或 jkt 不匹配一律 401，不能降级成 bearer。
	claims, claimsErr := r.keys.VerifyAccessToken(c.Request.Context(), in.Token, in.Resource)
	proof := strings.TrimSpace(in.DPoP)
	if claimsErr == nil && claims.CNFJKT != "" {
		if proof == "" || r.dpopVerify == nil {
			writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_dpop_proof", "DPoP proof required")
			return
		}
		p, err := r.dpopVerify.Verify(c.Request.Context(), proof, in.DPoPMethod, in.DPoPURL, in.Token)
		if err != nil || subtle.ConstantTimeCompare([]byte(claims.CNFJKT), []byte(p.JKT)) != 1 {
			writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_dpop_proof", "invalid DPoP proof")
			return
		}
	} else if proof != "" {
		writeOAuthError(c.Writer, http.StatusUnauthorized, "invalid_dpop_proof", "token is not DPoP-bound")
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
	resp, err := r.introspector.Authorize(c.Request.Context(), &authpb.AuthorizeRequest{
		Token: in.Token, TenantId: tenantID, Resource: in.Resource, Action: strings.ToLower(in.Action),
		OrgId: in.OrgID, Attrs: in.Attrs,
	})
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
