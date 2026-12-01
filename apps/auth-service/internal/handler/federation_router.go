package handler

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// FederationRouter 暴露外部 IdP 登录、回调、自助绑定与 SAML 元数据端点。
type FederationRouter struct {
	engine   *gin.Engine
	service  *federation.Service
	subjects *SubjectResolver
}

func NewFederationRouter(service *federation.Service) *FederationRouter {
	gin.SetMode(gin.ReleaseMode)
	r := &FederationRouter{engine: gin.New(), service: service}
	r.engine.Use(gin.Recovery())
	r.routes()
	return r
}

// SetSubjects 注入唯一的请求主体解析器。未注入时绑定端点 fail-closed。
func (r *FederationRouter) SetSubjects(resolver *SubjectResolver) { r.subjects = resolver }

func (r *FederationRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.engine.ServeHTTP(w, req)
}

func (r *FederationRouter) routes() {
	r.engine.GET("/api/v1/federation/providers", r.list)
	r.engine.GET("/api/v1/federation/:key/login", r.begin)
	r.engine.POST("/api/v1/federation/:key/login", r.passwordLogin)
	r.engine.GET("/api/v1/federation/:key/callback", r.callback)
	r.engine.POST("/api/v1/federation/:key/link/begin", r.linkBegin)
	r.engine.GET("/api/v1/federation/:key/link/callback", r.linkCallback)
	r.engine.POST("/api/v1/federation/:key/unlink", r.unlink)
	r.engine.GET("/saml/:key/metadata", r.metadata)
	r.engine.POST("/saml/:key/acs", r.samlACS)
}

func federationError(err error) *response.APIError {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, federation.ErrProviderNotFound), errors.Is(err, federation.ErrIdentityNotFound):
		return response.NewAPIError(response.CodeNotFound, "identity provider or identity not found", nil)
	case errors.Is(err, federation.ErrStateInvalid):
		return response.NewAPIError(response.CodeValidation, "invalid or expired federation state", nil)
	case errors.Is(err, federation.ErrLinkConflict):
		return response.NewAPIError(response.CodeConflict, "identity is bound to another account", nil)
	case errors.Is(err, federation.ErrLastLoginMethod):
		return response.NewAPIError(response.CodeConflict, "cannot remove the last login method", nil)
	case errors.Is(err, federation.ErrReauthentication):
		return response.NewAPIError(response.CodeUnauthorized, "recent authentication is required", nil)
	case errors.Is(err, federation.ErrCredentialStale):
		return response.NewAPIError(response.CodeUnauthorized, "credential generation changed, reauthenticate", nil)
	case errors.Is(err, fedbinding.ErrEmailInUse), errors.Is(err, fedbinding.ErrSourceInvalid):
		return response.NewAPIError(response.CodeConflict, "identity cannot be linked to this account", nil)
	}
	// 会话签发/准入返回的结构化 *APIError（含被 %w 包装的）必须原样透传：
	// response.Fail 用 errors.As 解析并保留原始状态码，折叠成 401 会把 403 跨区与
	// 503 存储故障说成「未认证」。
	var apiErr *response.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	// 未知错误 fail-closed 503：它更可能是存储/IdP 故障而非「未认证」，
	// 因此既不能折成 401，也不能把 err.Error() 原文当作对外文案。
	return response.NewAPIError(response.CodeStateUnavailable,
		"federation service temporarily unavailable", nil)
}

func (r *FederationRouter) tenant(req *http.Request) (string, *response.APIError) {
	tid := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tid == "" {
		return "", response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil)
	}
	return tid, nil
}

func (r *FederationRouter) list(c *gin.Context) {
	tenantID, apiErr := r.tenant(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	providers, err := r.service.List(c.Request.Context(), tenantID)
	if err != nil {
		response.Fail(c.Writer, federationError(err))
		return
	}
	response.OK(c.Writer, map[string]any{"providers": providers})
}

func (r *FederationRouter) begin(c *gin.Context) {
	tenantID, apiErr := r.tenant(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	result, err := r.service.Begin(c.Request.Context(), tenantID, c.Param("key"), c.Query("return_to"))
	if err != nil {
		response.Fail(c.Writer, federationError(err))
		return
	}
	if result.RedirectURL != "" {
		http.Redirect(c.Writer, c.Request, result.RedirectURL, http.StatusFound)
		return
	}
	response.OK(c.Writer, result)
}

func (r *FederationRouter) callback(c *gin.Context) {
	r.finish(c, c.Param("key"), c.Query("state"))
}

func (r *FederationRouter) samlACS(c *gin.Context) {
	r.finish(c, c.Param("key"), c.PostForm("RelayState"))
}

func (r *FederationRouter) finish(c *gin.Context, key, state string) {
	tenantID, apiErr := r.tenant(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	user, issued, returnURL, err := r.service.Callback(c.Request.Context(), tenantID, key, state, c.Request)
	if err != nil {
		response.Fail(c.Writer, federationError(err))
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
	tenantID, apiErr := r.tenant(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	user, issued, err := r.service.PasswordLogin(c.Request.Context(), tenantID, c.Param("key"), c.Request)
	if err != nil {
		response.Fail(c.Writer, federationError(err))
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
	subject, apiErr := r.subjects.Resolve(c.Request, SubjectSessionOnly)
	if apiErr != nil {
		return federation.LinkPrincipal{}, apiErr
	}
	if subject == nil || subject.Session == nil || subject.UserID == "" {
		return federation.LinkPrincipal{}, response.NewAPIError(response.CodeUnauthorized,
			"reauthentication is required", nil)
	}
	ctx := subject.Session.AuthContext()
	return federation.LinkPrincipal{
		UserID: subject.UserID, SessionID: subject.SessionID,
		CredentialVersion: subject.Session.CredentialVersion,
		AuthTime:          ctx.AuthTime, Methods: ctx.Methods,
	}, nil
}

func (r *FederationRouter) linkBegin(c *gin.Context) {
	tenantID, apiErr := r.tenant(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	principal, apiErr := r.linkPrincipal(c)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	result, err := r.service.BeginLink(c.Request.Context(), tenantID, c.Param("key"), c.Query("return_to"), principal)
	if err != nil {
		response.Fail(c.Writer, federationError(err))
		return
	}
	if result.RedirectURL != "" {
		http.Redirect(c.Writer, c.Request, result.RedirectURL, http.StatusFound)
		return
	}
	response.OK(c.Writer, result)
}

func (r *FederationRouter) linkCallback(c *gin.Context) {
	tenantID, apiErr := r.tenant(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	user, returnURL, err := r.service.LinkCallback(c.Request.Context(), tenantID, c.Param("key"), c.Query("state"), c.Request)
	if err != nil {
		response.Fail(c.Writer, federationError(err))
		return
	}
	// 绑定不是登录：此处不写会话 Cookie，只返回绑定结果。
	response.OK(c.Writer, map[string]any{"user_id": user.ID, "return_to": returnURL})
}

func (r *FederationRouter) unlink(c *gin.Context) {
	tenantID, apiErr := r.tenant(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	principal, apiErr := r.linkPrincipal(c)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	if err := r.service.Unlink(c.Request.Context(), tenantID, c.Param("key"), principal); err != nil {
		response.Fail(c.Writer, federationError(err))
		return
	}
	response.OK(c.Writer, map[string]string{"message": "identity unlinked"})
}

func (r *FederationRouter) metadata(c *gin.Context) {
	tenantID, apiErr := r.tenant(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	data, err := r.service.Metadata(c.Request.Context(), tenantID, c.Param("key"))
	if err != nil {
		response.Fail(c.Writer, federationError(err))
		return
	}
	c.Writer.Header().Set("Content-Type", "application/samlmetadata+xml")
	c.Writer.WriteHeader(http.StatusOK)
	_, _ = c.Writer.Write(data)
}
