package handler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/pending"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	waweb "github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// WebAuthnRouter 提供 Passkey 注册、认证与凭据管理端点。
type WebAuthnRouter struct {
	surface    *httpsurface.Surface
	manager    *waweb.Manager
	sessions   sso.Store
	subject    *SubjectResolver
	sessionIss *sessionissue.Issuer // 会话签发唯一入口；Passkey 登录不再自建策略
	// auth 与 challenges 让 Passkey 登录与账密登录走同一个完成判定。
	auth       *usecase.AuthUsecase
	challenges mfachallenge.Store
	issuer     string
}

// SetSecureCookiePolicy 把部署级 HTTPS 判定交给 HTTP surface 统一持有。
func (r *WebAuthnRouter) SetSecureCookiePolicy(fn func(*http.Request) bool) {
	if r.surface != nil {
		r.surface.SetSecureCookiePolicy(fn)
	}
}

func NewWebAuthnRouter(manager *waweb.Manager, sessions sso.Store, issuer *sessionissue.Issuer) *WebAuthnRouter {
	gin.SetMode(gin.ReleaseMode)
	r := &WebAuthnRouter{
		surface: httpsurface.New(httpsurface.Deps{}), manager: manager, sessions: sessions,
		sessionIss: issuer,
		subject:    NewSubjectResolver(sessions, nil),
	}
	r.routes()
	return r
}

// SetAuthentication 注入统一认证判定与待完成事务存储。
// 生产 main.go 必须调用：否则 Passkey 登录无法按当前策略判定保证等级。
func (r *WebAuthnRouter) SetAuthentication(auth *usecase.AuthUsecase, challenges mfachallenge.Store) {
	r.auth = auth
	r.challenges = challenges
}

// SetIssuer 注入 issuer 根地址（SSO 关闭时返回的授权 URL 需要它）。
func (r *WebAuthnRouter) SetIssuer(issuer string) { r.issuer = issuer }

func (r *WebAuthnRouter) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.surface.ServeHTTP(w, req)
}

func (r *WebAuthnRouter) Mount(s *httpsurface.Surface) { r.routesOn(s) }

func (r *WebAuthnRouter) routes() { r.routesOn(r.surface) }

func (r *WebAuthnRouter) routesOn(s *httpsurface.Surface) {
	s.Routes(
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/register/begin",
			Tenant: httpsurface.TenantHeader, Handler: r.registerBegin},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/register/finish",
			Tenant: httpsurface.TenantHeader, Handler: r.registerFinish},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/login/begin",
			Tenant: httpsurface.TenantHeader, Handler: r.loginBegin},
		httpsurface.Route{Method: http.MethodPost, Path: "/api/v1/webauthn/login/finish",
			Tenant: httpsurface.TenantHeader, Handler: r.loginFinish},
		httpsurface.Route{Method: http.MethodGet, Path: "/api/v1/webauthn/credentials",
			Tenant: httpsurface.TenantHeader, Handler: r.listCredentials},
		httpsurface.Route{Method: http.MethodDelete, Path: "/api/v1/webauthn/credentials/:id",
			Tenant: httpsurface.TenantHeader, Handler: r.deleteCredential},
	)
}

func (r *WebAuthnRouter) ready(w http.ResponseWriter) bool {
	if r.manager == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "WebAuthn not configured", nil))
		return false
	}
	return true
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
	}
	// 存储/DB 等基础设施故障已是精确 *APIError 的，原样透传（保留 503/403 语义）。
	var apiErr *response.APIError
	if errors.As(err, &apiErr) {
		return apiErr
	}
	// 未知错误 fail-closed 503：它不是「协议验证失败」（400），文案固定不回传底层细节。
	return response.NewAPIError(response.CodeStateUnavailable,
		"WebAuthn verification temporarily unavailable", nil)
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
	if err := r.surface.DecodeJSON(req, &in); err != nil {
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
	tenantID := r.surface.TenantID(req)
	if r.sessionIss == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"SSO session issuance is not configured", nil))
		return
	}
	// 与 loginFinish 同一准入起点：跨区/不可用租户在触碰 ceremony manager 之前被拒绝。
	ticket, err := r.sessionIss.Admit(req.Context(), tenantID)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	tenantID = ticket.TenantID()
	var in struct {
		Identifier string `json:"identifier"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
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
	if r.sessionIss == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"SSO session issuance is not configured", nil))
		return
	}
	// 纯本地校验先做：畸形请求以 400 拒绝，不触发租户准入读取。
	var in struct {
		SessionID     string          `json:"session_id"`
		Credential    json.RawMessage `json:"credential"`
		Authorization *authzBinding   `json:"authorization,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if in.SessionID == "" || len(in.Credential) == 0 {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "session_id and credential are required", nil))
		return
	}
	ticket, err := r.sessionIss.Admit(req.Context(), r.surface.TenantID(req))
	if err != nil {
		response.Fail(c.Writer, err) // 400/403/503 原样上抛，与其它登录入口同一语义
		return
	}
	tenantID := ticket.TenantID()
	ctx := domain.WithTenant(req.Context(), tenantID)
	u, userVerified, err := r.manager.FinishLoginWithEvidence(ctx, tenantID, in.SessionID, in.Credential)
	if err != nil {
		response.Fail(c.Writer, waError(err))
		return
	}
	// 断言成功只证明「持有凭据」；是否达到当前要求仍由统一判定决定。
	// 仅 UP 的断言在强制 MFA 下不构成完成，需要补充独立因子（C40）。
	subject := authn.NewContext(tenantID, u.ID, u.CredentialVersion, time.Now().UTC(), authn.MethodWebAuthn)
	subject.UserVerified = userVerified
	if r.auth != nil {
		decision, decErr := r.auth.Decide(ctx, subject, u.MFARequired)
		if decErr != nil {
			response.Fail(c.Writer, decErr)
			return
		}
		if !decision.Complete() {
			// 与账密/MFA 入口共用同一个受限事务 module；HTTP 401 由 pending 的原因码映射。
			response.Fail(c.Writer, pending.Begin(ctx, r.challenges, subject,
				in.Authorization.toBinding(), decision))
			return
		}
	}
	delivery, err := deliverLogin(ctx, r.sessionIss, tenantID, subject, in.Authorization.toBinding(), r.issuer, r.surface.CookieSecure(req))
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	writeLoginDelivery(c.Writer, delivery, nil)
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
