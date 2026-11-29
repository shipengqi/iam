package handler

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Client 是已注册应用的最小视图。
type Client struct {
	TenantID    string
	ClientID    string
	RedirectURI string
	Name        string
}

// ClientReader 供 OIDC 端点校验 client_id 与 redirect_uri。
type ClientReader interface {
	GetByClientID(ctx context.Context, tenantID, clientID string) (*Client, error)
}

// OIDCRouter 注册 OIDC Provider 端点。
type OIDCRouter struct {
	engine      *gin.Engine
	flow        *oidc.Flow
	keys        *oidc.KeyManager
	clients     ClientReader
	auth        *usecase.AuthUsecase
	issuer      string
	sessions    sso.Store            // 可选：未注入时 authorize 退化为账密直接认证
	configs     usecase.ConfigReader // deprecated：兼容未迁移的旧测试
	admission   tenantadmission.TenantAdmission
	revocations oidc.RevocationStore             // 可选：注入后支持 token 即时撤销
	revocation  platformcred.SubjectRevocation    // C3 作废深模块：登出/revoke 端点唯一入口
	subject     *SubjectResolver                  // 认证域统一主体解析；由 SetSSO 注入
}

func NewOIDCRouter(flow *oidc.Flow, keys *oidc.KeyManager, clients ClientReader, auth *usecase.AuthUsecase, issuer string) *OIDCRouter {
	r := &OIDCRouter{
		engine: gin.New(), flow: flow, keys: keys, clients: clients, auth: auth, issuer: issuer,
		// 先用 Bearer 凭证初始化；SetSSO 注入会话后重建，两条装配路径都非空。
		subject: NewSubjectResolver(nil, keys),
	}
	r.engine.Use(gin.Recovery())
	r.routes()
	return r
}

// SetSSO 启用 SSO Session 支持（会话创建、静默认证、单点登出）。
func (r *OIDCRouter) SetSSO(sessions sso.Store, configs usecase.ConfigReader) {
	r.sessions = sessions
	r.configs = configs
	r.subject = NewSubjectResolver(sessions, r.keys)
}

// SetAdmission 注入租户准入 seam（生产路径必须调用，覆盖 deprecated 兼容层）。
func (r *OIDCRouter) SetAdmission(a tenantadmission.TenantAdmission) { r.admission = a }

// SetRevocations 启用 access token 即时撤销（登出 / OAuth2 revoke 端点）。
func (r *OIDCRouter) SetRevocations(store oidc.RevocationStore) { r.revocations = store }

// SetRevocation 注入 C3 作废深模块；生产装配必须显式调用。
func (r *OIDCRouter) SetRevocation(svc platformcred.SubjectRevocation) { r.revocation = svc }

// subjectRevocation 返回本路由使用的作废 seam。生产由 SetRevocation 注入；
// 仅配置 RevocationStore 时用同一对 port 构造平台 module，避免调用点手写顺序。
func (r *OIDCRouter) subjectRevocation() platformcred.SubjectRevocation {
	if r.revocation != nil {
		return r.revocation
	}
	if r.revocations != nil {
		return platformcred.New(authcred.NewRedisSink(r.revocations, r.sessions), nil, oidc.DefaultRevocationTTL)
	}
	return nil
}

func (r *OIDCRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) { r.engine.ServeHTTP(w, req) }

func (r *OIDCRouter) routes() {
	r.engine.GET("/.well-known/openid-configuration", r.discovery)
	r.engine.GET("/oauth2/jwks", r.jwks)
	r.engine.GET("/oauth2/authorize", r.authorize)
	r.engine.POST("/oauth2/token", r.token)
	r.engine.POST("/oauth2/revoke", r.revokeToken)
	r.engine.GET("/oauth2/userinfo", r.userinfo)
	// SSO 端点
	r.engine.POST("/api/v1/sso/login", r.ssoLogin)
	r.engine.POST("/api/v1/sso/logout", r.ssoLogout)
}

const ssoCookieName = "iam_sso"

// ssoConfig 加载租户 SSO 配置。
func (r *OIDCRouter) ssoConfig(ctx context.Context, tenantID string) (domain.AuthPolicy, error) {
	if r.admission != nil {
		adm, err := r.admission.Admit(ctx, tenantID)
		if err != nil {
			return domain.AuthPolicy{}, err
		}
		return adm.Config().Auth, nil
	}
	if r.configs == nil {
		return domain.DefaultTenantConfig().Auth, nil
	}
	cfg, err := r.configs.GetConfig(ctx, tenantID)
	if err != nil {
		return domain.AuthPolicy{}, err
	}
	return cfg.Auth, nil
}

// ssoLogin 账密登录成功后创建 SSO Session 并下发 HttpOnly Cookie。
func (r *OIDCRouter) ssoLogin(c *gin.Context) {
	w, req := c.Writer, c.Request
	tenantID := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tenantID == "" {
		response.Fail(w, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil))
		return
	}
	policy, err := r.ssoConfig(req.Context(), tenantID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if !policy.SSOEnabled {
		response.Fail(w, response.NewAPIError(response.CodeForbidden, "SSO is disabled for this tenant", nil))
		return
	}
	if r.sessions == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "SSO session store not configured", nil))
		return
	}
	var in struct {
		Identifier string `json:"identifier"`
		Password   string `json:"password"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	ctx := domain.WithTenant(req.Context(), tenantID)
	result, err := r.auth.Login(ctx, usecase.LoginInput{Identifier: in.Identifier, Password: in.Password})
	if err != nil {
		response.Fail(w, err)
		return
	}
	ttl := time.Duration(policy.SSOSessionTTL) * time.Second
	sess, err := r.sessions.Create(ctx, tenantID, result.User.ID, ttl)
	if err != nil {
		response.Fail(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: ssoCookieName, Value: sess.ID, Path: "/",
		HttpOnly: true, Secure: req.TLS != nil, SameSite: http.SameSiteLaxMode,
		MaxAge: policy.SSOSessionTTL,
	})
	response.OK(w, map[string]any{"user_id": result.User.ID, "expires_at": sess.ExpiresAt})
}

// ssoLogout 单点登出：删除当前会话与该用户的所有会话。
func (r *OIDCRouter) ssoLogout(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	cookieID := ""
	if cookie, err := req.Cookie(ssoCookieName); err == nil {
		cookieID = cookie.Value
	}

	// 主体解析委托给认证域统一的 SubjectResolver：登出接受 SSO 会话或 Bearer，
	// 信任规则与 X-User-ID 冲突检测都在 implementation 内，不再散落在此 handler。
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOrBearer)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	tenantID, userID := subject.TenantID, subject.UserID

	// 单点登出：范围与顺序由 C3 持有；关键失败 503，不再吞错。
	if userID != "" {
		rev := r.subjectRevocation()
		if rev == nil {
			response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "credential revocation not configured", nil))
			return
		}
		if err := rev.Revoke(ctx, platformcred.Scope{
			TenantID: tenantID, UserID: userID, SessionID: cookieID, Reason: platformcred.ReasonLogout,
		}); err != nil {
			response.Fail(w, err)
			return
		}
	} else if cookieID != "" && r.revocations != nil {
		// 只有会话标识、没有主体时只能做单 session 撤销。
		if err := r.revocations.RevokeSession(ctx, tenantID, cookieID, oidc.DefaultRevocationTTL); err != nil {
			response.Fail(w, err)
			return
		}
		if r.sessions != nil {
			if err := r.sessions.Delete(ctx, tenantID, cookieID); err != nil {
				response.Fail(w, err)
				return
			}
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: ssoCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
	})
	response.OK(w, map[string]string{"message": "logged out"})
}

func (r *OIDCRouter) discovery(c *gin.Context) {
	w := c.Writer
	response.OK(w, map[string]any{
		"issuer":                                r.issuer,
		"authorization_endpoint":                r.issuer + "/oauth2/authorize",
		"token_endpoint":                        r.issuer + "/oauth2/token",
		"revocation_endpoint":                   r.issuer + "/oauth2/revoke",
		"userinfo_endpoint":                     r.issuer + "/oauth2/userinfo",
		"jwks_uri":                              r.issuer + "/oauth2/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"code_challenge_methods_supported":      []string{"S256"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"scopes_supported":                      []string{"openid", "profile"},
	})
}

func (r *OIDCRouter) jwks(c *gin.Context) {
	w := c.Writer
	data, err := r.keys.JWKS()
	if err != nil {
		response.Fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// authorize 支持 SSO Session 静默认证：
//   - prompt=none：无有效 SSO Session 时按 OIDC 规范返回 error=login_required；
//   - 有 SSO Session：直接签发 code（跨应用静默认证）；
//   - 未注入 SSO 或租户关闭 SSO：退化为账密认证（向后兼容）。
func (r *OIDCRouter) authorize(c *gin.Context) {
	w, req := c.Writer, c.Request
	q := req.URL.Query()
	tenantID := strings.TrimSpace(q.Get("tenant_id"))
	if tenantID == "" {
		tenantID = strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	}
	if tenantID == "" {
		response.Fail(w, response.NewAPIError(response.CodeTenantMissing, "tenant_id is required", nil))
		return
	}
	clientID := q.Get("client_id")
	client, err := r.clients.GetByClientID(req.Context(), tenantID, clientID)
	if err != nil || client == nil {
		response.Fail(w, response.NewAPIError(response.CodeNotFound, "client not found", nil))
		return
	}
	redirectURI := q.Get("redirect_uri")
	if redirectURI == "" {
		redirectURI = client.RedirectURI
	}
	if redirectURI != client.RedirectURI {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "redirect_uri mismatch", nil))
		return
	}

	authReq := oidc.AuthRequest{
		ClientID: clientID, RedirectURI: redirectURI,
		ResponseType: q.Get("response_type"), Scope: q.Get("scope"),
		State: q.Get("state"), Nonce: q.Get("nonce"),
		CodeChallenge: q.Get("code_challenge"), TenantID: tenantID,
	}
	if err := authReq.Validate(); err != nil {
		response.Fail(w, response.NewAPIError(response.CodeValidation, err.Error(), nil))
		return
	}

	ctx := domain.WithTenant(req.Context(), tenantID)
	var userID, sessionID string

	// 优先尝试 SSO Session（由租户开关控制）。
	policy, err := r.ssoConfig(ctx, tenantID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	if r.sessions != nil && policy.SSOEnabled {
		if cookie, err := req.Cookie(ssoCookieName); err == nil && cookie.Value != "" {
			if sess, err := r.sessions.Get(ctx, tenantID, cookie.Value); err == nil {
				userID = sess.UserID
				sessionID = cookie.Value
				// 滑动续期
				_ = r.sessions.Touch(ctx, tenantID, cookie.Value, time.Duration(policy.SSOSessionTTL)*time.Second)
			}
		}
	}

	if userID == "" {
		// 无有效会话
		if q.Get("prompt") == "none" {
			// OIDC 规范：静默认证失败时重定向回 client 并带 error 参数。
			sep := "?"
			if strings.Contains(redirectURI, "?") {
				sep = "&"
			}
			u := redirectURI + sep + "error=login_required&state=" + q.Get("state")
			http.Redirect(w, req, u, http.StatusFound)
			return
		}
		// 退化为账密认证（未启用 SSO 或未建会话）
		result, err := r.auth.Login(ctx, usecase.LoginInput{
			Identifier: q.Get("identifier"), Password: q.Get("password"),
			CaptchaID: q.Get("captcha_id"), CaptchaAns: q.Get("captcha_answer"),
		})
		if err != nil {
			response.Fail(w, err)
			return
		}
		userID = result.User.ID
	}

	authReq.SessionID = sessionID // 让 token 继承会话 ID，登出时可按 sid 撤销
	url, err := r.flow.Authorize(ctx, authReq, userID)
	if err != nil {
		response.Fail(w, err)
		return
	}
	http.Redirect(w, req, url, http.StatusFound)
}

func (r *OIDCRouter) token(c *gin.Context) {
	w, req := c.Writer, c.Request
	if err := req.ParseForm(); err != nil {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "invalid form", nil))
		return
	}
	grantType := req.Form.Get("grant_type")
	var tokens *oidc.TokenResponse
	var err error
	switch grantType {
	case "authorization_code":
		tokens, err = r.flow.Exchange(req.Context(),
			req.Form.Get("code"), req.Form.Get("code_verifier"),
			req.Form.Get("client_id"), req.Form.Get("redirect_uri"))
	case "refresh_token":
		tokens, err = r.flow.Refresh(req.Context(), req.Form.Get("refresh_token"))
	default:
		err = response.NewAPIError(response.CodeValidation, "unsupported grant_type", nil)
	}
	if err != nil {
		response.Fail(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	response.OK(w, tokens)
}

// revokeToken 实现 RFC 7009 风格的即时撤销：撤销 jti 本体及该会话/用户此前签发的 token。
// 已失效的 token 同样返回成功（幂等），避免泄露 token 状态。
func (r *OIDCRouter) revokeToken(c *gin.Context) {
	w, req := c.Writer, c.Request
	if err := req.ParseForm(); err != nil {
		response.OK(w, map[string]any{"revoked": false})
		return
	}
	claims, err := r.keys.VerifyToken(req.Context(), req.Form.Get("token"))
	if err != nil {
		response.OK(w, map[string]any{"revoked": false})
		return
	}
	rev := r.subjectRevocation()
	if rev == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "credential revocation not configured", nil))
		return
	}
	if err := rev.Revoke(req.Context(), platformcred.Scope{
		TenantID: claims.TenantID, UserID: claims.Subject,
		SessionID: claims.SessionID, JTI: claims.JTI, Reason: platformcred.ReasonLogout,
	}); err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]any{"revoked": true})
}

func (r *OIDCRouter) userinfo(c *gin.Context) {
	w, req := c.Writer, c.Request
	authHeader := req.Header.Get("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		response.Fail(w, response.NewAPIError(response.CodeForbidden, "bearer token required", nil))
		return
	}
	token := strings.TrimPrefix(authHeader, "Bearer ")
	claims, err := r.keys.VerifyToken(req.Context(), token)
	if err != nil {
		response.Fail(w, response.NewAPIError(response.CodeForbidden, "invalid token", nil))
		return
	}
	response.OK(w, map[string]any{
		"sub": claims.Subject, "tid": claims.TenantID,
		"roles": claims.Roles, "org_id": claims.OrgID,
	})
}

// CombinedRouter 把认证端点与 OIDC 端点挂载到同一个 ServeMux，便于单进程测试。
type CombinedRouter struct {
	auth       *Router
	oidc       *OIDCRouter
	captcha    *CaptchaRouter
	public     *PublicRouter
	webauthn   *WebAuthnRouter
	federation *FederationRouter
}

func NewCombinedRouter(auth *Router, oidcRouter *OIDCRouter, captchaRouter ...*CaptchaRouter) *CombinedRouter {
	c := &CombinedRouter{auth: auth, oidc: oidcRouter}
	if len(captchaRouter) > 0 {
		c.captcha = captchaRouter[0]
	}
	return c
}

// SetPublic 挂载托管页面所需的公开只读端点。
func (c *CombinedRouter) SetPublic(public *PublicRouter) { c.public = public }

// SetWebAuthn 挂载 Passkey 注册/认证端点（未配置时这些路径返回 404）。
func (c *CombinedRouter) SetWebAuthn(router *WebAuthnRouter) { c.webauthn = router }

// SetFederation 挂载外部 IdP 联邦端点。
func (c *CombinedRouter) SetFederation(router *FederationRouter) { c.federation = router }

func (c *CombinedRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	// 公开品牌/配置端点优先（托管页面启动时需要）
	if c.public != nil && strings.HasPrefix(req.URL.Path, "/api/v1/public/") {
		c.public.ServeHTTP(w, req)
		return
	}
	// OIDC、SSO、双模式验证码端点路径优先
	if strings.HasPrefix(req.URL.Path, "/oauth2/") ||
		strings.HasPrefix(req.URL.Path, "/.well-known/") ||
		strings.HasPrefix(req.URL.Path, "/api/v1/sso/") {
		c.oidc.ServeHTTP(w, req)
		return
	}
	if c.captcha != nil && strings.HasPrefix(req.URL.Path, "/api/v1/captcha") {
		c.captcha.ServeHTTP(w, req)
		return
	}
	if c.webauthn != nil && strings.HasPrefix(req.URL.Path, "/api/v1/webauthn") {
		c.webauthn.ServeHTTP(w, req)
		return
	}
	if c.federation != nil && (strings.HasPrefix(req.URL.Path, "/api/v1/federation") || strings.HasPrefix(req.URL.Path, "/saml/")) {
		c.federation.ServeHTTP(w, req)
		return
	}
	c.auth.ServeHTTP(w, req)
}
