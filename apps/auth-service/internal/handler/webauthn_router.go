package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	wa "github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	waweb "github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// WebAuthnRouter 提供 Passkey 注册、认证与凭据管理端点。
type WebAuthnRouter struct {
	engine    *gin.Engine
	manager   *waweb.Manager
	sessions  sso.Store
	configs   wa.ConfigReader // deprecated：兼容未迁移的旧测试
	admission tenantadmission.TenantAdmission
	subject   *SubjectResolver
}

func NewWebAuthnRouter(manager *waweb.Manager, sessions sso.Store, configs wa.ConfigReader) *WebAuthnRouter {
	gin.SetMode(gin.ReleaseMode)
	r := &WebAuthnRouter{
		engine: gin.New(), manager: manager, sessions: sessions, configs: configs,
		admission: tenantadmission.AdaptLegacy(configs),
		subject:   NewSubjectResolver(sessions, nil),
	}
	r.engine.Use(gin.Recovery())
	r.routes()
	return r
}

// SetAdmission 注入租户准入 seam（生产路径必须调用，覆盖 deprecated 兼容层）。
func (r *WebAuthnRouter) SetAdmission(a tenantadmission.TenantAdmission) { r.admission = a }

func (r *WebAuthnRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.engine.ServeHTTP(w, req)
}

func (r *WebAuthnRouter) routes() {
	r.engine.POST("/api/v1/webauthn/register/begin", r.registerBegin)
	r.engine.POST("/api/v1/webauthn/register/finish", r.registerFinish)
	r.engine.POST("/api/v1/webauthn/login/begin", r.loginBegin)
	r.engine.POST("/api/v1/webauthn/login/finish", r.loginFinish)
	r.engine.GET("/api/v1/webauthn/credentials", r.listCredentials)
	r.engine.DELETE("/api/v1/webauthn/credentials/:id", r.deleteCredential)
}

func (r *WebAuthnRouter) ready(w http.ResponseWriter) bool {
	if r.manager == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "WebAuthn not configured", nil))
		return false
	}
	return true
}

func (r *WebAuthnRouter) tenantID(req *http.Request) (string, *response.APIError) {
	tid := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tid == "" {
		return "", response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil)
	}
	return tid, nil
}

// currentUser 要求已登录 SSO Session：注册与管理凭据都必须在已认证态下操作。
// 解析委托给认证域统一的 SubjectResolver，信任级别为 SessionOnly。
func (r *WebAuthnRouter) currentUser(req *http.Request) (string, string, *response.APIError) {
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		return "", "", apiErr
	}
	return subject.TenantID, subject.UserID, nil
}

func waError(err error) *response.APIError {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, waweb.ErrSessionInvalid):
		return response.NewAPIError(response.CodeValidation, "WebAuthn ceremony session invalid or expired", nil)
	case errors.Is(err, waweb.ErrUserDisabled):
		return response.NewAPIError(response.CodeForbidden, "user is not active", nil)
	case errors.Is(err, waweb.ErrCredentialExists):
		return response.NewAPIError(response.CodeConflict, "credential already registered", nil)
	case errors.Is(err, waweb.ErrCredentialUnknown), errors.Is(err, waweb.ErrNotFound):
		return response.NewAPIError(response.CodeNotFound, "credential or user not found", nil)
	default:
		// 协议错误不回传底层细节，避免泄露服务端配置与 challenge。
		return response.NewAPIError(response.CodeValidation, "WebAuthn verification failed", nil)
	}
}

func (r *WebAuthnRouter) registerBegin(c *gin.Context) {
	req := c.Request
	if !r.ready(c.Writer) {
		return
	}
	tenantID, userID, apiErr := r.currentUser(req)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	options, sessionID, err := r.manager.BeginRegistration(req.Context(), tenantID, userID)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	response.OK(c.Writer, map[string]any{"session_id": sessionID, "options": options})
}

func (r *WebAuthnRouter) registerFinish(c *gin.Context) {
	req := c.Request
	if !r.ready(c.Writer) {
		return
	}
	tenantID, userID, apiErr := r.currentUser(req)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	var in struct {
		SessionID  string          `json:"session_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if in.SessionID == "" || len(in.Credential) == 0 {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "session_id and credential are required", nil))
		return
	}
	if err := r.manager.FinishRegistration(req.Context(), tenantID, userID, in.SessionID, in.Credential); err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	response.OK(c.Writer, map[string]string{"message": "credential registered"})
}

func (r *WebAuthnRouter) loginBegin(c *gin.Context) {
	req := c.Request
	if !r.ready(c.Writer) {
		return
	}
	tenantID, apiErr := r.tenantID(req)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	var in struct {
		Identifier string `json:"identifier"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if strings.TrimSpace(in.Identifier) == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "identifier is required", nil))
		return
	}
	options, sessionID, err := r.manager.BeginLogin(req.Context(), tenantID, in.Identifier)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	response.OK(c.Writer, map[string]any{"session_id": sessionID, "options": options})
}

func (r *WebAuthnRouter) loginFinish(c *gin.Context) {
	req := c.Request
	if !r.ready(c.Writer) {
		return
	}
	tenantID, apiErr := r.tenantID(req)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	var in struct {
		SessionID  string          `json:"session_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if in.SessionID == "" || len(in.Credential) == 0 {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "session_id and credential are required", nil))
		return
	}
	u, err := r.manager.FinishLogin(req.Context(), tenantID, in.SessionID, in.Credential)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	// Passkey 认证成功后创建 SSO Session，与账密登录保持一致。
	if r.sessions == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeInternal, "SSO session store not configured", nil))
		return
	}
	policy, err := r.ssoConfig(req.Context(), tenantID)
	if err != nil {
		response.Fail(c.Writer, response.Internal(err))
		return
	}
	if !policy.SSOEnabled {
		response.Fail(c.Writer, response.NewAPIError(response.CodeForbidden, "SSO is disabled for this tenant", nil))
		return
	}
	ttl := time.Duration(policy.SSOSessionTTL) * time.Second
	sess, err := r.sessions.Create(req.Context(), tenantID, u.ID, ttl)
	if err != nil {
		response.Fail(c.Writer, response.Internal(err))
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: ssoCookieName, Value: sess.ID, Path: "/",
		HttpOnly: true, Secure: req.TLS != nil, SameSite: http.SameSiteLaxMode,
		MaxAge: policy.SSOSessionTTL,
	})
	response.OK(c.Writer, map[string]any{"user_id": u.ID, "expires_at": sess.ExpiresAt})
}

func (r *WebAuthnRouter) ssoConfig(ctx context.Context, tenantID string) (domain.AuthPolicy, error) {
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

func (r *WebAuthnRouter) listCredentials(c *gin.Context) {
	if !r.ready(c.Writer) {
		return
	}
	tenantID, userID, apiErr := r.currentUser(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	creds, err := r.manager.ListCredentials(c.Request.Context(), tenantID, userID)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	response.OK(c.Writer, map[string]any{"credentials": creds})
}

func (r *WebAuthnRouter) deleteCredential(c *gin.Context) {
	if !r.ready(c.Writer) {
		return
	}
	tenantID, userID, apiErr := r.currentUser(c.Request)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	id, err := base64.RawURLEncoding.DecodeString(c.Param("id"))
	if err != nil || len(id) == 0 {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "invalid credential id", nil))
		return
	}
	if err := r.manager.DeleteCredential(c.Request.Context(), tenantID, userID, id); err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	response.OK(c.Writer, map[string]string{"message": "credential deleted"})
}
