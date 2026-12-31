package handler

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authz"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oauthauthorization"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionlogout"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Client 是已注册应用的最小视图。
type Client = oidc.Client

// ClientReader 供 OIDC 端点校验 client_id 与 redirect_uri。
type ClientReader interface {
	GetByClientID(ctx context.Context, tenantID, clientID string) (*Client, error)
}

// PermissionReader 是 OAuth 授权面的唯一来源：主体实际拥有的权限码。
// 它与策略快照共用主库版本校验，角色撤销后下一次签发立即生效。
type PermissionReader interface {
	PermissionsFor(ctx context.Context, tenantID, subject string) ([]string, error)
}

type LogoutNotifier = sessionlogout.Notifier

// OIDCRouter is the protocol HTTP adapter; authorization rules and account routes are separately constructed modules.
type OIDCRouter struct {
	surface       *httpsurface.Surface
	flow          *oidc.Flow
	keys          *oidc.KeyManager
	clients       ClientReader
	clientAuth    *oidc.ClientAuthenticator
	issuer        string
	coordinator   *sessionlogout.Module
	logoutModule  *logout
	limiter       *ratelimit.Limiter
	authorization *authz.Module
	identity      *identity.Resolver
	dpopVerify    DPoPVerifier
	oauth         *oauthauthorization.Module
	accounts      *AccountRouter
}
type OIDCRouterDeps struct {
	Surface       *httpsurface.Surface
	Flow          *oidc.Flow
	Keys          *oidc.KeyManager
	Clients       ClientReader
	Issuer        string
	Logout        *sessionlogout.Module
	Limiter       *ratelimit.Limiter
	Authorization *authz.Module
	Identity      *identity.Resolver
	OAuth         *oauthauthorization.Module
	Accounts      *AccountRouter
	DPoPVerify    DPoPVerifier
}

// DPoPVerifier 与共享决策模块使用同一个证明校验接口。
type DPoPVerifier = authz.DPoPVerifier

// NewOIDCRouter constructs the whole module in one call.
func NewOIDCRouter(d OIDCRouterDeps) *OIDCRouter {
	if d.Surface == nil || d.Flow == nil || d.Keys == nil || d.Clients == nil || d.Logout == nil || d.Limiter == nil || d.Authorization == nil || d.Identity == nil || d.OAuth == nil || d.Accounts == nil {
		panic("handler: incomplete OIDC module dependencies")
	}
	r := &OIDCRouter{
		surface:       d.Surface,
		flow:          d.Flow,
		keys:          d.Keys,
		clients:       d.Clients,
		clientAuth:    oidc.NewClientAuthenticator(d.Clients),
		issuer:        d.Issuer,
		coordinator:   d.Logout,
		limiter:       d.Limiter,
		authorization: d.Authorization,
		identity:      d.Identity,
		dpopVerify:    d.DPoPVerify,
		oauth:         d.OAuth,
		accounts:      d.Accounts,
	}
	r.logoutModule = newLogout(d.Logout, d.Logout.NotifyScope, func(w http.ResponseWriter, req *http.Request) { sessionissue.Clear(w, r.surface.CookieSecure(req)) })
	r.routesOn(d.Surface)
	return r
}
func (r *OIDCRouter) logout() *logout { return r.logoutModule }

func (r *OIDCRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.surface.ServeHTTP(w, req) }

// Mount 把 OIDC 端点声明挂到组合 surface。构造期已挂到同一实例时直接返回，
// 避免同一 surface 上重复注册导致 gin panic。
func (r *OIDCRouter) Mount(s *httpsurface.Surface) {
	if s == nil || s == r.surface {
		return
	}
	r.surface = s
	r.routesOn(s)
	r.accounts.Mount(s)
}

func (r *OIDCRouter) routes() { r.routesOn(r.surface) }

func (r *OIDCRouter) routesOn(s *httpsurface.Surface) {
	introspectLimit := r.limiter.Middleware("token")
	pathTenant := func(method, path string, handler gin.HandlerFunc, middlewares ...gin.HandlerFunc) httpsurface.Route {
		return httpsurface.Route{
			Method: method, Path: "/t/:tenantID" + path,
			Tenant: httpsurface.TenantPathParam, TenantParam: "tenantID",
			Middlewares: middlewares, Handler: handler, BrowserNavigation: path == "/oauth2/authorize" || path == "/oauth2/end_session",
		}
	}
	s.Routes(
		httpsurface.Route{Method: http.MethodGet, Path: "/.well-known/openid-configuration", Handler: r.discovery},
		httpsurface.Route{Method: http.MethodGet, Path: "/.well-known/oauth-authorization-server", Handler: r.authorizationServerMetadata},
		httpsurface.Route{Method: http.MethodGet, Path: "/oauth2/jwks", Handler: r.jwks},
		// authorize 与 ssoLogin 都承载账密/会话认证，共用登录限流桶。
		httpsurface.Route{Method: http.MethodGet, Path: "/oauth2/authorize",
			Middlewares: []gin.HandlerFunc{r.protocolLimit("login")}, Handler: r.authorize, BrowserNavigation: true},
		// PAR 是 authorize 之前的一次参数投递，与 token 端点共用调用方限流桶。
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/par",
			Middlewares: []gin.HandlerFunc{r.protocolLimit("token")}, Handler: r.par},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/token",
			Middlewares: []gin.HandlerFunc{r.protocolLimit("token")}, Handler: r.token},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/revoke", Handler: r.revokeToken},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/introspect",
			Middlewares: []gin.HandlerFunc{introspectLimit}, Handler: r.rfcIntrospect},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/authorize-check",
			Middlewares: []gin.HandlerFunc{introspectLimit}, Handler: r.authorizeCheck},
		httpsurface.Route{Method: http.MethodGet, Path: "/oauth2/userinfo", Handler: r.userinfo},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/consent/challenge", Handler: r.consentChallenge},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/consent/decision", Handler: r.consentDecision},
		httpsurface.Route{Method: http.MethodGet, Path: "/oauth2/end_session", Handler: r.endSession, BrowserNavigation: true},
		httpsurface.Route{Method: http.MethodPost, Path: "/oauth2/end_session", Handler: r.endSession, BrowserNavigation: true},
		pathTenant(http.MethodGet, "/.well-known/openid-configuration", r.discovery),
		pathTenant(http.MethodGet, "/.well-known/oauth-authorization-server", r.authorizationServerMetadata),
		pathTenant(http.MethodGet, "/oauth2/jwks", r.jwks),
		pathTenant(http.MethodGet, "/oauth2/authorize", r.authorize, r.protocolLimit("login")),
		pathTenant(http.MethodPost, "/oauth2/par", r.par, r.protocolLimit("token")),
		pathTenant(http.MethodPost, "/oauth2/token", r.token, r.protocolLimit("token")),
		// discovery 里的 revocation / end_session 用 per-tenant issuer 拼接，
		// 因此这两个端点必须有 pathTenant 变体，否则按文档拼出的 URL 会 404。
		pathTenant(http.MethodPost, "/oauth2/revoke", r.revokeToken),
		pathTenant(http.MethodGet, "/oauth2/end_session", r.endSession),
		pathTenant(http.MethodPost, "/oauth2/end_session", r.endSession),
		pathTenant(http.MethodGet, "/oauth2/userinfo", r.userinfo),
		pathTenant(http.MethodPost, "/oauth2/userinfo", r.userinfo),
		pathTenant(http.MethodPost, "/oauth2/introspect", r.rfcIntrospect, introspectLimit),
		pathTenant(http.MethodPost, "/oauth2/authorize-check", r.authorizeCheck, introspectLimit),
	)
}

// metadataMap 是 OIDC Discovery 与 RFC 8414 AS Metadata 的唯一字段来源。
// 两份文档共有字段只在这里声明一次：任何一侧单独加字段都会立刻表现为漂移，
// 而不是让资源端读到两份互相矛盾的元数据。
//
// oidc 为 true 时追加 OIDC 专有字段（id_token 签名算法、claims、subject 类型、
// end_session、backchannel logout）；RFC 8414 文档不得包含它们。
func metadataMap(issuer string, oidc bool) map[string]any {
	m := map[string]any{
		"issuer":                                        issuer,
		"authorization_endpoint":                        issuer + "/oauth2/authorize",
		"token_endpoint":                                issuer + "/oauth2/token",
		"pushed_authorization_request_endpoint":         issuer + "/oauth2/par",
		"jwks_uri":                                      issuer + "/oauth2/jwks",
		"revocation_endpoint":                           issuer + "/oauth2/revoke",
		"introspection_endpoint":                        issuer + "/oauth2/introspect",
		"response_types_supported":                      []string{"code"},
		"response_modes_supported":                      []string{"query"},
		"grant_types_supported":                         []string{"authorization_code", "refresh_token", "client_credentials"},
		"token_endpoint_auth_methods_supported":         []string{"none", "client_secret_basic"},
		"revocation_endpoint_auth_methods_supported":    []string{"none", "client_secret_basic"},
		"introspection_endpoint_auth_methods_supported": []string{"client_secret_basic"},
		"code_challenge_methods_supported":              []string{"S256"},
		"scopes_supported":                              []string{"openid", "profile", "email", "phone"},
		"authorization_details_types_supported":         []string{},
		"dpop_signing_alg_values_supported":             []string{"RS256", "ES256"},
		// request_uri 只由 PAR 签发（RFC 9126）；JAR 的 request 参数仍不支持。
		"request_parameter_supported":     false,
		"request_uri_parameter_supported": true,
	}
	if !oidc {
		return m
	}
	m["userinfo_endpoint"] = issuer + "/oauth2/userinfo"
	m["end_session_endpoint"] = issuer + "/oauth2/end_session"
	m["backchannel_logout_supported"] = true
	m["backchannel_logout_session_supported"] = true
	m["subject_types_supported"] = []string{"public"}
	m["id_token_signing_alg_values_supported"] = []string{"RS256"}
	m["claims_supported"] = []string{"sub", "tid", "iss", "aud", "exp", "iat", "auth_time", "acr", "amr", "email", "email_verified", "phone_number", "phone_number_verified", "actor_type"}
	m["claims_parameter_supported"] = false
	m["prompt_values_supported"] = []string{"none", "login"}
	m["acr_values_supported"] = []string{"urn:iam:acr:mfa"}
	return m
}

// issuerFor 返回本次请求对应的 issuer 根：per-tenant 路由用租户 issuer，
// 根路由用部署 issuer。所有文档中的端点 URL 都必须以它为前缀。
func (r *OIDCRouter) issuerFor(c *gin.Context) string {
	if tenant := c.Param("tenantID"); tenant != "" {
		return r.keys.IssuerForTenant(tenant)
	}
	return r.issuer
}

func (r *OIDCRouter) discovery(c *gin.Context) {
	protocolJSON(c.Writer, 200, metadataMap(r.issuerFor(c), true))
}

// authorizationServerMetadata 提供 RFC 8414 文档：纯 OAuth 2.0 客户端不应为了
// 发现端点而读取 OIDC 专有字段。
func (r *OIDCRouter) authorizationServerMetadata(c *gin.Context) {
	protocolJSON(c.Writer, 200, metadataMap(r.issuerFor(c), false))
}

func (r *OIDCRouter) jwks(c *gin.Context) {
	w := c.Writer
	// 按租户返回公钥集：discovery 的 issuer 是 per-tenant 的，JWKS 也必须
	// 随租户隔离，否则资源端按 issuer 取 JWKS 会跨租户接受 token。
	data, err := r.keys.JWKSWithContext(c.Request.Context(), c.Param("tenantID"))
	if err != nil {
		response.Fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func sessionToken(req *http.Request) string {
	cookie, err := req.Cookie(sessionissue.CookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}
func (r *OIDCRouter) authorize(c *gin.Context) {
	result, err := r.oauth.Authorize(c.Request.Context(), oauthauthorization.AuthorizationInput{Params: c.Request.URL.Query(), TenantID: r.surface.TenantID(c.Request), SessionToken: sessionToken(c.Request)})
	if err != nil {
		authorizeFailure(c, err)
		return
	}
	http.Redirect(c.Writer, c.Request, result.RedirectURL, http.StatusFound)
}

func (r *OIDCRouter) token(c *gin.Context) {
	w, req := c.Writer, c.Request
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := req.ParseForm(); err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", "invalid form"))
		return
	}
	form := req.PostForm
	for key, values := range form {
		if len(values) != 1 {
			protocolFail(w, oidc.ProtocolError("invalid_request", "duplicate "+key))
			return
		}
	}
	grantType := form.Get("grant_type")
	if grantType != "authorization_code" && grantType != "refresh_token" && grantType != "client_credentials" {
		protocolFail(w, oidc.ProtocolError("unsupported_grant_type", "unsupported grant_type"))
		return
	}
	// DPoP：请求头存在即必须校验通过；校验器未装配时拒绝（fail-closed）。
	// jkt 通过 ctx 绑定到 token 的 cnf，资源端后续必须出示持有证明。
	// htu 必须按本次请求的 issuer 根比对：per-tenant 端点签出的证明 htu 是
	// /t/:tenantID/oauth2/token，用部署 issuer 比对会让所有租户路径恒失败。
	dpopJKT := ""
	if proof := strings.TrimSpace(req.Header.Get("DPoP")); proof != "" {
		if r.dpopVerify == nil {
			protocolFail(w, oidc.ProtocolError("invalid_request", "DPoP is not available"))
			return
		}
		p, err := r.dpopVerify.Verify(req.Context(), proof, http.MethodPost, r.issuerFor(c)+"/oauth2/token", "")
		if err != nil {
			protocolFail(w, oidc.ProtocolError("invalid_dpop_proof", "DPoP proof verification failed"))
			return
		}
		dpopJKT = p.JKT
	}
	// client_credentials 没有授权码/refresh token 可派生租户：租户来自 path/header，
	// 且强制 client_secret_basic（与 R-13 introspect 调用方同一认证语义）。
	if grantType == "client_credentials" {
		r.clientCredentials(c, form, dpopJKT)
		return
	}
	creds, credErr := parseFormClientAuth(req, form, clientAuthOptions{})
	if credErr != nil {
		protocolFail(w, credErr)
		return
	}
	clientID, method, secret := creds.ClientID, creds.Method, creds.Secret
	credential := form.Get("code")
	if grantType == "refresh_token" {
		credential = form.Get("refresh_token")
	}
	tenant, tenantErr := r.flow.TokenTenant(req.Context(), grantType, credential)
	if tenantErr != nil {
		protocolFail(w, tenantErr)
		return
	}
	expected := c.Param("tenantID")
	if expected == "" {
		expected = r.surface.TenantID(req)
	}
	if expected != "" && expected != tenant {
		protocolFail(w, oidc.ProtocolError("invalid_grant", "credential belongs to another identity domain"))
		return
	}
	// /token 同样不经过 tenantMiddleware（租户来自 code/refresh token），
	// 在这里挂请求级 memo：surface.Admit、客户端策略、Flow 签发与两次 Sign
	// 共享同一请求上下文，避免重复查租户版本与凭据状态。
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
		domain.WithTenant(req.Context(), tenant)))
	ctx = oidc.WithClientAuthentication(ctx, tenant, clientID, method, secret)
	if dpopJKT != "" {
		ctx = oidc.WithDPoP(ctx, dpopJKT)
	}
	if grantType == "refresh_token" {
		// request_id 是可选扩展；同一次重试必须保留原 ID 与参数。
		ctx = oidc.WithRefreshRequest(ctx, form.Get("request_id"), oidc.RefreshFingerprint(form))
	}
	if _, err := r.surface.Admit(ctx, tenant); err != nil {
		protocolFail(w, err)
		return
	}
	var tokens *oidc.TokenResponse
	var err error
	switch grantType {
	case "authorization_code":
		tokens, err = r.flow.Exchange(ctx,
			form.Get("code"), form.Get("code_verifier"),
			clientID, form.Get("redirect_uri"))
	case "refresh_token":
		if form.Has("scope") || form.Has("resource") {
			protocolFail(w, oidc.ProtocolError("invalid_request", "refresh uses the original grant scope and resource"))
			return
		}
		tokens, err = r.flow.Refresh(ctx, form.Get("refresh_token"))
	default:
		err = response.NewAPIError(response.CodeValidation, "unsupported grant_type", nil)
	}
	if err != nil {
		protocolFail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	protocolJSON(w, 200, tokens)
}

// clientCredentials 处理机器主体取 token：租户来自 path（已由 middleware 绑定），
// 凭证强制 client_secret_basic。所有失败都不区分 client 不存在与 secret 错误。
func (r *OIDCRouter) clientCredentials(c *gin.Context, form url.Values, dpopJKT string) {
	w, req := c.Writer, c.Request
	creds, credErr := parseFormClientAuth(req, form, clientAuthOptions{
		confidentialOnly: true, rejectAssertion: true,
	})
	if credErr != nil {
		protocolFail(w, credErr)
		return
	}
	id, secret := creds.ClientID, creds.Secret
	tenant := c.Param("tenantID")
	if tenant == "" {
		tenant = r.surface.TenantID(req)
	}
	if tenant == "" {
		protocolFail(w, oidc.ProtocolError("invalid_request", "tenant is required for client_credentials"))
		return
	}
	resource := form.Get("resource")
	if resource == "" {
		resource = oidc.UserinfoAudience
	}
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
		domain.WithTenant(req.Context(), tenant)))
	ctx = oidc.WithClientAuthentication(ctx, tenant, id, "client_secret_basic", secret)
	if dpopJKT != "" {
		ctx = oidc.WithDPoP(ctx, dpopJKT)
	}
	// 调用方认证委托给统一的 oidc.ClientAuthenticator，先于服务账户/权限查询完成，
	// 防止靠「client 不存在 / 非服务账户 / RBAC 不含某 scope」响应差异枚举客户端。
	client, err := r.clientAuth.Authenticate(ctx, tenant, id, "client_secret_basic", secret,
		oidc.ClientAuthPolicy{ConfidentialOnly: true})
	if err != nil {
		protocolFail(w, err)
		return
	}
	if client.ServiceAccountID == "" {
		protocolFail(w, oidc.ProtocolError("unauthorized_client", "client is not a service account"))
		return
	}
	// 机器主体的 scope 也必须落在角色权限内：否则 client_credentials
	// 的 scope 与 RBAC 是两套并行机制，应用可以靠申请 scope 提权。
	scope, err := r.oauth.ServiceScope(ctx, tenant, client.ServiceAccountID, form.Get("scope"))
	if err != nil {
		protocolFail(w, err)
		return
	}
	tokens, err := r.flow.ClientCredentials(ctx, tenant, id, scope, resource)
	if err != nil {
		protocolFail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	protocolJSON(w, 200, tokens)
}

// revokeToken 实现 RFC 7009 撤销端点。判定顺序固定为「调用方认证 → token 归属 →
// 撤销」，前两步任何一步不满足都不撤销：
//   - 调用方必须按 discovery 声明的方式认证（confidential 用 client_secret_basic，
//     public 用 client_id），失败统一 401 invalid_client，不区分「不存在」与
//     「secret 错误」；
//   - token 的租户与 client_id 必须属于该调用方，否则按 RFC 7009 §2.2 返回
//     200 {"revoked": false}，不把端点变成 token 存在性探针；
//   - access token 与 refresh token 都必须支持；token_type_hint 只影响尝试顺序。
//
// 已失效的 token 同样返回成功（幂等），避免泄露 token 状态。
func (r *OIDCRouter) revokeToken(c *gin.Context) {
	w, req := c.Writer, c.Request
	if err := req.ParseForm(); err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", "malformed request body"))
		return
	}
	token := strings.TrimSpace(req.PostForm.Get("token"))
	tenantID, err := r.revokeTenant(c, token)
	if err != nil {
		protocolFail(w, err)
		return
	}
	if tenantID == "" {
		// 没有身份域就无法定位调用方 client，按「调用方未认证」拒绝。
		protocolFail(w, &oidc.OAuthError{Code: "invalid_client", Description: "tenant is required", Status: 401})
		return
	}
	client, err := r.revokeCaller(req, tenantID)
	if err != nil {
		protocolFail(w, err)
		return
	}
	revoked := false
	if token != "" {
		if strings.EqualFold(strings.TrimSpace(req.PostForm.Get("token_type_hint")), "refresh_token") {
			revoked, err = r.revokeRefreshToken(req.Context(), tenantID, client, token)
			if !revoked && err == nil {
				revoked, err = r.revokeAccessToken(req.Context(), tenantID, client, token)
			}
		} else {
			revoked, err = r.revokeAccessToken(req.Context(), tenantID, client, token)
			if !revoked && err == nil {
				revoked, err = r.revokeRefreshToken(req.Context(), tenantID, client, token)
			}
		}
		if err != nil {
			protocolFail(w, err)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	response.OK(w, map[string]any{"revoked": revoked})
}

// revokeTenant 定位调用方所属身份域：路径租户 → 请求头租户 → 显式 tenant_id →
// token 自身的绑定。access token 的 tid 是未验签提示，它只决定去哪个租户查
// client 与密钥环，认证与验签仍必须通过；refresh token 是不透明凭证，租户只能
// 从存储里的原始授权绑定读出（与 /oauth2/token 解析 refresh 的租户同一条路）。
func (r *OIDCRouter) revokeTenant(c *gin.Context, token string) (string, error) {
	if tenant := strings.TrimSpace(c.Param("tenantID")); tenant != "" {
		return tenant, nil
	}
	if tenant := strings.TrimSpace(r.surface.TenantID(c.Request)); tenant != "" {
		return tenant, nil
	}
	if tenant := strings.TrimSpace(c.PostForm("tenant_id")); tenant != "" {
		return tenant, nil
	}
	if token == "" {
		return "", nil
	}
	if hinted, err := oidc.UnverifiedTenantID(token); err == nil && hinted != "" {
		return hinted, nil
	}
	grant, err := r.flow.InspectRefreshToken(c.Request.Context(), token)
	switch {
	case err == nil:
		return grant.TenantID, nil
	case errors.Is(err, oidc.ErrRefreshInvalid):
		return "", nil
	default:
		// 凭证存储不可用时不能把它读成「租户不存在」，否则 503 会被伪装成 401。
		return "", err
	}
}

// revokeCaller 委托给统一的 oidc.ClientAuthenticator 认证撤销端点调用方。
func (r *OIDCRouter) revokeCaller(req *http.Request, tenantID string) (*oidc.Client, error) {
	creds, err := parseFormClientAuth(req, req.PostForm, clientAuthOptions{
		rejectAssertion: true, missingClientAsUnauthorized: true, badEncodingAsUnauthorized: true,
	})
	if err != nil {
		return nil, err
	}
	return r.clientAuth.Authenticate(req.Context(), tenantID, creds.ClientID, creds.Method, creds.Secret, oidc.ClientAuthPolicy{})
}

// revokeAccessToken 只撤销调用方自己的 access token：单次 RSA 验签后校验
// audience 落在调用方已登记范围且租户/client_id 一致，消除按 audience 数量的 O(N) 验签循环。
func (r *OIDCRouter) revokeAccessToken(ctx context.Context, tenantID string, client *oidc.Client, token string) (bool, error) {
	if len(client.ResourceAudiences) == 0 {
		return false, nil
	}
	claims, err := r.keys.VerifyAccessTokenAnyAudience(ctx, token)
	if err != nil {
		if errors.Is(err, oidc.ErrRevocationUnavailable) {
			return false, response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil)
		}
		return false, nil
	}
	if !authz.AudienceInScope(client.ResourceAudiences, claims.Audiences) || claims.TenantID != tenantID || claims.ClientID != client.ClientID {
		return false, nil
	}
	// 单 Token 撤销只作用于明确获准的 JTI；同时知道 UserID 不得扩大为账号级。
	if err := r.coordinator.Revoke(ctx, platformcred.Scope{
		TenantID: claims.TenantID, UserID: claims.Subject,
		JTI: claims.JTI, Target: platformcred.TargetToken, Reason: platformcred.ReasonLogout,
	}); err != nil {
		return false, err
	}
	return true, nil
}

// revokeRefreshToken 只撤销调用方自己的 refresh token。归属校验用的是存储里的
// 原始授权绑定，不是请求声明；未知/过期 token 与「别人的 token」同样返回
// revoked:false，存储不可用则保持 503。
func (r *OIDCRouter) revokeRefreshToken(ctx context.Context, tenantID string, client *oidc.Client, token string) (bool, error) {
	grant, err := r.flow.InspectRefreshToken(ctx, token)
	if err != nil {
		if errors.Is(err, oidc.ErrRefreshInvalid) {
			return false, nil
		}
		return false, err
	}
	if grant.TenantID != tenantID || grant.ClientID != client.ClientID {
		return false, nil
	}
	return r.flow.RevokeRefreshToken(ctx, token)
}

// userinfo 接受 Bearer 与 DPoP 两种认证方案，但 token 的 cnf.jkt 决定是否
// 必须出示持有证明：DPoP-bound token 按 Bearer 使用、或不带证明，一律 401。
func (r *OIDCRouter) userinfo(c *gin.Context) {
	w, req := c.Writer, c.Request
	scheme, token, ok := strings.Cut(strings.TrimSpace(req.Header.Get("Authorization")), " ")
	token = strings.TrimSpace(token)
	if !ok || token == "" || !(strings.EqualFold(scheme, "Bearer") || strings.EqualFold(scheme, "DPoP")) {
		protocolBearerError(w, "invalid_token", 401)
		return
	}
	resolved, reason, _ := r.identity.Resolve(req.Context(), token, c.Param("tenantID"))
	if reason != "" {
		if reason == identity.ReasonStateUnavailable {
			protocolFail(w, response.NewAPIError(response.CodeStateUnavailable, "identity state unavailable", nil))
			return
		}
		// revoked / expired / invalid / mismatch / missing 在 userinfo 协议里
		// 都是同一个 bearer 拒绝，不再各自解析错误文本。
		protocolBearerError(w, "invalid_token", 401)
		return
	}
	if code := r.dpopProofError(c, resolved.Claims, token); code != "" {
		protocolDPoPError(w, code, 401)
		return
	}
	r.writeUserinfo(c, resolved)
}

// CombinedRouter 把所有认证端点挂到同一张 route table。
// 它不再按路径前缀转发：端点在注册时就声明自己的完整路径，
// 因此新端点不会因漏改前缀清单而静默 404；未挂载的 adapter 路径仍然是 404。
type CombinedRouter struct {
	surface    *httpsurface.Surface
	auth       *Router
	oidc       *OIDCRouter
	captcha    *CaptchaRouter
	public     *PublicRouter
	webauthn   *WebAuthnRouter
	federation *FederationRouter
}

// CombinedRouterDeps is the complete endpoint graph. WebAuthn and Federation
// are configuration-driven optional modules; every other endpoint is required.
type CombinedRouterDeps struct {
	Surface    *httpsurface.Surface
	Auth       *Router
	OIDC       *OIDCRouter
	Captcha    *CaptchaRouter
	Public     *PublicRouter
	WebAuthn   *WebAuthnRouter
	Federation *FederationRouter
}

// NewCombinedRouter mounts every endpoint module on one route table. No module
// is attached after construction, so there is no partial HTTP surface.
func NewCombinedRouter(deps CombinedRouterDeps) *CombinedRouter {
	if deps.Surface == nil {
		panic("handler: HTTP surface is required")
	}
	c := &CombinedRouter{
		surface: deps.Surface, auth: deps.Auth, oidc: deps.OIDC,
		captcha: deps.Captcha, public: deps.Public,
		webauthn: deps.WebAuthn, federation: deps.Federation,
	}
	if c.auth != nil {
		c.auth.Mount(c.surface)
	}
	if c.oidc != nil {
		c.oidc.Mount(c.surface)
	}
	if c.captcha != nil {
		c.captcha.Mount(c.surface)
	}
	if c.public != nil {
		c.public.Mount(c.surface)
	}
	if c.webauthn != nil {
		c.webauthn.Mount(c.surface)
	}
	if c.federation != nil {
		c.federation.Mount(c.surface)
	}
	return c
}

func (c *CombinedRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	c.surface.ServeHTTP(w, req)
}
