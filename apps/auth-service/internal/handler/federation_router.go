package handler

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// FederationRouter 暴露外部 IdP 登录、回调与 SAML 元数据端点。
type FederationRouter struct {
	engine  *gin.Engine
	service *federation.Service
}

func NewFederationRouter(service *federation.Service) *FederationRouter {
	gin.SetMode(gin.ReleaseMode)
	r := &FederationRouter{engine: gin.New(), service: service}
	r.engine.Use(gin.Recovery())
	r.routes()
	return r
}

func (r *FederationRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.engine.ServeHTTP(w, req)
}

func (r *FederationRouter) routes() {
	r.engine.GET("/api/v1/federation/providers", r.list)
	r.engine.GET("/api/v1/federation/:key/login", r.begin)
	r.engine.POST("/api/v1/federation/:key/login", r.passwordLogin)
	r.engine.GET("/api/v1/federation/:key/callback", r.callback)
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
	default:
		return response.NewAPIError(response.CodeUnauthorized, err.Error(), nil)
	}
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
	user, sess, returnURL, err := r.service.Callback(c.Request.Context(), tenantID, key, state, c.Request)
	if err != nil {
		response.Fail(c.Writer, federationError(err))
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: ssoCookieName, Value: sess.ID, Path: "/", HttpOnly: true,
		Secure: c.Request.TLS != nil, SameSite: http.SameSiteLaxMode,
		MaxAge: int(time.Until(sess.ExpiresAt).Seconds()),
	})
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
	user, sess, err := r.service.PasswordLogin(c.Request.Context(), tenantID, c.Param("key"), c.Request)
	if err != nil {
		response.Fail(c.Writer, federationError(err))
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: ssoCookieName, Value: sess.ID, Path: "/", HttpOnly: true,
		Secure: c.Request.TLS != nil, SameSite: http.SameSiteLaxMode,
		MaxAge: int(time.Until(sess.ExpiresAt).Seconds()),
	})
	response.OK(c.Writer, map[string]any{"user_id": user.ID, "expires_at": sess.ExpiresAt})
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
