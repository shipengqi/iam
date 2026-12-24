package handler

import (
	"errors"
	"html"
	"net/http"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// FederationRouter 暴露外部 IdP 登录、回调、自助绑定与 SAML 元数据端点。
type FederationRouter struct {
	surface  *httpsurface.Surface
	service  *federation.Service
	subjects *SubjectResolver
	limiter  *ratelimit.Limiter
}

// FederationRouterDeps is the complete interface of the federation module.
// The subject resolver is required: binding endpoints must never fall back to
// an unauthenticated identity. The limiter is required too: LDAP 密码登录是
// 一个可被离线字典攻击的入口，装配期缺少限流器不能静默退化为「不限流」。
type FederationRouterDeps struct {
	Surface  *httpsurface.Surface
	Service  *federation.Service
	Subjects *SubjectResolver
	Limiter  *ratelimit.Limiter
}

// NewFederationRouter constructs the whole module in one call.
func NewFederationRouter(deps FederationRouterDeps) *FederationRouter {
	if deps.Surface == nil || deps.Limiter == nil {
		panic("handler: incomplete federation module dependencies")
	}
	gin.SetMode(gin.ReleaseMode)
	r := &FederationRouter{surface: deps.Surface, service: deps.Service,
		subjects: deps.Subjects, limiter: deps.Limiter}
	r.routesOn(deps.Surface)
	return r
}

// limit 返回指定 scope 的限流中间件；限流器在构造期捕获，请求期只读。
func (r *FederationRouter) limit(scope string) gin.HandlerFunc {
	return r.limiter.Middleware(scope)
}

func (r *FederationRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.surface.ServeHTTP(w, req)
}

func (r *FederationRouter) Mount(s *httpsurface.Surface) {
	if s == nil || s == r.surface {
		return
	}
	r.surface = s
	r.routesOn(s)
}

func (r *FederationRouter) routes() { r.routesOn(r.surface) }

func (r *FederationRouter) routesOn(s *httpsurface.Surface) {
	isBrowserNav := func(path string) bool {
		return strings.HasSuffix(path, "/callback") || strings.HasSuffix(path, "/login") || strings.HasSuffix(path, "/acs") || strings.HasSuffix(path, "/slo")
	}
	tenantRoute := func(method, path string, handler gin.HandlerFunc) httpsurface.Route {
		return httpsurface.Route{Method: method, Path: path,
			Tenant: httpsurface.TenantHeader, Handler: handler, BrowserNavigation: isBrowserNav(path)}
	}
	pathTenantRoute := func(method, path string, handler gin.HandlerFunc, middlewares ...gin.HandlerFunc) httpsurface.Route {
		return httpsurface.Route{Method: method, Path: "/t/:tenantID" + path,
			Tenant: httpsurface.TenantPathParam, TenantParam: "tenantID",
			Middlewares: middlewares, Handler: handler, BrowserNavigation: isBrowserNav(path)}
	}
	s.Routes(
		tenantRoute(http.MethodGet, "/api/v1/federation/providers", r.list),
		tenantRoute(http.MethodGet, "/api/v1/federation/:key/login", r.begin),
		// LDAP 密码登录接受用户名/密码并直接验凭据，必须与本地登录同一条限流策略。
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/federation/:key/login",
			Tenant:      httpsurface.TenantHeader,
			Middlewares: []gin.HandlerFunc{r.limit("login")}, Handler: r.passwordLogin},
		tenantRoute(http.MethodGet, "/api/v1/federation/:key/callback", r.callback),
		tenantRoute(http.MethodPost, "/api/v1/federation/:key/link/begin", r.linkBegin),
		tenantRoute(http.MethodGet, "/api/v1/federation/:key/link/callback", r.linkCallback),
		tenantRoute(http.MethodPost, "/api/v1/federation/:key/unlink", r.unlink),
		tenantRoute(http.MethodGet, "/saml/:key/metadata", r.metadata),
		tenantRoute(http.MethodPost, "/saml/:key/acs", r.samlACS),
		tenantRoute(http.MethodGet, "/saml/:key/slo", r.samlSLO),
		tenantRoute(http.MethodPost, "/saml/:key/slo", r.samlSLO),
		// 路径租户变体：浏览器跳转与外部 IdP 回调/SAML POST 无法携带 X-Tenant-ID，
		// 必须走 /t/:tenantID/...（与 OIDC 路由一致）。
		pathTenantRoute(http.MethodGet, "/api/v1/federation/providers", r.list),
		pathTenantRoute(http.MethodGet, "/api/v1/federation/:key/login", r.begin),
		pathTenantRoute(http.MethodPost, "/api/v1/federation/:key/login", r.passwordLogin, r.limit("login")),
		pathTenantRoute(http.MethodGet, "/api/v1/federation/:key/callback", r.callback),
		pathTenantRoute(http.MethodPost, "/api/v1/federation/:key/link/begin", r.linkBegin),
		pathTenantRoute(http.MethodGet, "/api/v1/federation/:key/link/callback", r.linkCallback),
		pathTenantRoute(http.MethodPost, "/api/v1/federation/:key/unlink", r.unlink),
		pathTenantRoute(http.MethodGet, "/saml/:key/metadata", r.metadata),
		pathTenantRoute(http.MethodPost, "/saml/:key/acs", r.samlACS),
		pathTenantRoute(http.MethodGet, "/saml/:key/slo", r.samlSLO),
		pathTenantRoute(http.MethodPost, "/saml/:key/slo", r.samlSLO),
	)
}

func federationError(err error) *response.APIError {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, federation.ErrProviderNotFound), errors.Is(err, federation.ErrIdentityNotFound):
		return response.NewAPIError(response.CodeNotFound, "identity provider or identity not found", nil)
	case errors.Is(err, federation.ErrStateInvalid):
		return response.NewAPIError(response.CodeValidation, "invalid or expired federation state", nil)
	case errors.Is(err, federation.ErrReturnURLInvalid):
		return response.NewAPIError(response.CodeValidation, "return_to must be a same-origin path", nil)
	case errors.Is(err, federation.ErrLinkConflict):
		return response.NewAPIError(response.CodeConflict, "identity is bound to another account", nil)
	case errors.Is(err, federation.ErrLastLoginMethod):
		return response.NewAPIError(response.CodeConflict, "cannot remove the last login method", nil)
	case errors.Is(err, federation.ErrReauthentication):
		return response.NewAPIError(response.CodeUnauthorized, "recent authentication is required", nil)
	case errors.Is(err, federation.ErrCredentialStale):
		return response.NewAPIError(response.CodeUnauthorized, "credential generation changed, reauthenticate", nil)
	}
	// 绑定域哨兵由平台模块统一映射；会话签发/准入的结构化 APIError 也在那里原样透传。
	if mapped := fedbinding.APIError(err); mapped != nil {
		return mapped
	}
	// 未知错误 fail-closed 503：它更可能是存储/IdP 故障而非「未认证」，
	// 因此既不能折成 401，也不能把 err.Error() 原文当作对外文案。
	return response.NewAPIError(response.CodeStateUnavailable,
		"federation service temporarily unavailable", nil)
}

func (r *FederationRouter) list(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	providers, err := r.service.List(c.Request.Context(), tenantID)
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	response.OK(c.Writer, map[string]any{"providers": providers})
}

func (r *FederationRouter) begin(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	result, err := r.service.Begin(c.Request.Context(), tenantID, c.Param("key"), c.Query("return_to"))
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	writeBeginResult(c, result)
}

func writeBeginResult(c *gin.Context, result federation.BeginResult) {
	if result.RedirectURL != "" && strings.TrimSpace(c.Query("format")) != "json" {
		if strings.EqualFold(result.Method, http.MethodPost) {
			writeFederationPostForm(c.Writer, result)
			return
		}
		http.Redirect(c.Writer, c.Request, result.RedirectURL, http.StatusFound)
		return
	}
	response.OK(c.Writer, result)
}

func writeFederationPostForm(w http.ResponseWriter, result federation.BeginResult) {
	keys := make([]string, 0, len(result.FormFields))
	for k := range result.FormFields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><body onload="document.forms[0].submit()"><form method="POST" action="`)
	b.WriteString(html.EscapeString(result.RedirectURL))
	b.WriteString(`">`)
	for _, k := range keys {
		b.WriteString(`<input type="hidden" name="`)
		b.WriteString(html.EscapeString(k))
		b.WriteString(`" value="`)
		b.WriteString(html.EscapeString(result.FormFields[k]))
		b.WriteString(`">`)
	}
	b.WriteString(`<noscript><button type="submit">Continue</button></noscript></form></body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func (r *FederationRouter) callback(c *gin.Context) {
	r.finish(c, c.Param("key"), c.Query("state"))
}

func (r *FederationRouter) samlSLO(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	res, err := r.service.SAMLSLO(c.Request.Context(), tenantID, c.Param("key"), c.Request)
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	if res.IsRequest {
		sessionissue.Clear(c.Writer, r.surface.CookieSecure(c.Request))
	}
	if res.RedirectURL != "" && strings.TrimSpace(c.Query("format")) != "json" {
		http.Redirect(c.Writer, c.Request, res.RedirectURL, http.StatusFound)
		return
	}
	response.OK(c.Writer, map[string]any{"logged_out": true, "redirect_url": res.RedirectURL})
}

func (r *FederationRouter) samlACS(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	user, issued, returnURL, purpose, err := r.service.SAMLCallback(c.Request.Context(), tenantID, c.Param("key"),
		c.PostForm("RelayState"), c.Request, r.surface.CookieSecure(c.Request))
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	if purpose == federation.PurposeLink {
		// 自助绑定不是登录：不写会话 Cookie，支持浏览器跳回 return_to 或 JSON 响应。
		if strings.TrimSpace(c.Query("format")) == "json" || !httpsurface.WantsHTML(c.Request) {
			response.OK(c.Writer, map[string]any{"user_id": user.ID, "return_to": returnURL})
			return
		}
		http.Redirect(c.Writer, c.Request, returnURL, http.StatusSeeOther)
		return
	}
	if issued != nil {
		issued.Write(c.Writer)
	}
	if strings.TrimSpace(c.Query("format")) == "json" {
		response.OK(c.Writer, map[string]any{"user_id": user.ID, "return_to": returnURL})
		return
	}
	http.Redirect(c.Writer, c.Request, returnURL, http.StatusSeeOther)
}

func (r *FederationRouter) finish(c *gin.Context, key, state string) {
	tenantID := r.surface.TenantID(c.Request)
	user, issued, returnURL, err := r.service.Callback(c.Request.Context(), tenantID, key, state, c.Request,
		r.surface.CookieSecure(c.Request))
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	issued.Write(c.Writer)
	if strings.TrimSpace(c.Query("format")) == "json" {
		response.OK(c.Writer, map[string]any{"user_id": user.ID, "return_to": returnURL})
		return
	}
	http.Redirect(c.Writer, c.Request, returnURL, http.StatusSeeOther)
}

func (r *FederationRouter) passwordLogin(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	user, issued, err := r.service.PasswordLogin(c.Request.Context(), tenantID, c.Param("key"), c.Request,
		r.surface.CookieSecure(c.Request))
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	issued.Write(c.Writer)
	response.OK(c.Writer, map[string]any{"user_id": user.ID, "expires_at": issued.Session.ExpiresAt})
}

// linkPrincipal 只接受 SSO 会话：自助绑定必须由已验证的本地账号发起，
// X-User-ID 等请求头不参与决定主体。
func (r *FederationRouter) linkPrincipal(c *gin.Context) (federation.LinkPrincipal, *response.APIError) {
	if r.subjects == nil {
		return federation.LinkPrincipal{}, response.NewAPIError(response.CodeStateUnavailable,
			"subject resolver is not configured", nil)
	}
	req := c.Request
	// 路径租户路由（/t/:tenantID/...）不携带 X-Tenant-ID 请求头，补齐到请求副本供 SubjectResolver 按该租户验会话。
	if strings.TrimSpace(req.Header.Get("X-Tenant-ID")) == "" {
		if tid := r.surface.TenantID(req); tid != "" {
			clone := req.Clone(req.Context())
			clone.Header.Set("X-Tenant-ID", tid)
			req = clone
		}
	}
	subject, apiErr := r.subjects.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		return federation.LinkPrincipal{}, apiErr
	}
	if subject == nil || subject.Session == nil || subject.UserID == "" {
		return federation.LinkPrincipal{}, response.NewAPIError(response.CodeUnauthorized,
			"reauthentication is required", nil)
	}
	ctx := subject.Session.AuthContext()
	return federation.LinkPrincipal{
		UserID: subject.UserID, SessionID: subject.SessionHandle,
		CredentialVersion: subject.Session.CredentialVersion,
		AuthTime:          ctx.AuthTime, Methods: ctx.Methods,
		UserVerified: ctx.UserVerified,
	}, nil
}

func (r *FederationRouter) linkBegin(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	principal, apiErr := r.linkPrincipal(c)
	if apiErr != nil {
		httpsurface.Fail(c, apiErr)
		return
	}
	result, err := r.service.BeginLink(c.Request.Context(), tenantID, c.Param("key"), c.Query("return_to"), principal)
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	writeBeginResult(c, result)
}

func (r *FederationRouter) linkCallback(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	user, returnURL, err := r.service.LinkCallback(c.Request.Context(), tenantID, c.Param("key"), c.Query("state"), c.Request)
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	// 绑定不是登录：此处不写会话 Cookie，只返回绑定结果。
	response.OK(c.Writer, map[string]any{"user_id": user.ID, "return_to": returnURL})
}

func (r *FederationRouter) unlink(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	principal, apiErr := r.linkPrincipal(c)
	if apiErr != nil {
		httpsurface.Fail(c, apiErr)
		return
	}
	if err := r.service.Unlink(c.Request.Context(), tenantID, c.Param("key"), principal); err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	response.OK(c.Writer, map[string]string{"message": "identity unlinked"})
}

func (r *FederationRouter) metadata(c *gin.Context) {
	tenantID := r.surface.TenantID(c.Request)
	data, err := r.service.Metadata(c.Request.Context(), tenantID, c.Param("key"))
	if err != nil {
		httpsurface.Fail(c, federationError(err))
		return
	}
	c.Writer.Header().Set("Content-Type", "application/samlmetadata+xml")
	c.Writer.WriteHeader(http.StatusOK)
	_, _ = c.Writer.Write(data)
}
