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
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	waweb "github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// WebAuthnRouter 提供 Passkey 注册、认证与凭据管理端点。
type WebAuthnRouter struct {
	engine     *gin.Engine
	manager    *waweb.Manager
	sessions   sso.Store
	subject    *SubjectResolver
	sessionIss *sessionissue.Issuer // 会话签发唯一入口；Passkey 登录不再自建策略
	// auth 与 challenges 让 Passkey 登录与账密登录走同一个完成判定。
	auth       *usecase.AuthUsecase
	challenges mfachallenge.Store
	issuer     string
	// secureCookie 是部署级 HTTPS 判定；未注入时只信 r.TLS。
	secureCookie func(*http.Request) bool
}

// SetSecureCookiePolicy 注入部署级 HTTPS 判定。
func (r *WebAuthnRouter) SetSecureCookiePolicy(fn func(*http.Request) bool) {
	if fn != nil {
		r.secureCookie = fn
	}
}

func (r *WebAuthnRouter) cookieSecure(req *http.Request) bool {
	if r.secureCookie == nil {
		return httpmiddleware.SecureFromRequest(req)
	}
	return r.secureCookie(req)
}

func NewWebAuthnRouter(manager *waweb.Manager, sessions sso.Store, issuer *sessionissue.Issuer) *WebAuthnRouter {
	gin.SetMode(gin.ReleaseMode)
	r := &WebAuthnRouter{
		engine: gin.New(), manager: manager, sessions: sessions,
		sessionIss: issuer,
		subject:    NewSubjectResolver(sessions, nil),
	}
	r.engine.Use(gin.Recovery())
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
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if in.SessionID == "" || len(in.Credential) == 0 {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "session_id and credential are required", nil))
		return
	}
	ticket, err := r.sessionIss.Admit(req.Context(), req.Header.Get("X-Tenant-ID"))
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
			if r.challenges == nil {
				response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
					"MFA challenge store is not configured", nil))
				return
			}
			token, issueErr := r.challenges.IssueTransaction(ctx, mfachallenge.Challenge{
				TenantID: tenantID, UserID: u.ID, CredentialVersion: u.CredentialVersion,
				Purpose: mfachallenge.PurposeLogin, Methods: subject.Methods, AuthTime: subject.AuthTime,
				UserVerified: subject.UserVerified, Binding: in.Authorization.toBinding(),
			})
			if issueErr != nil {
				response.Fail(c.Writer, issueErr)
				return
			}
			response.Fail(c.Writer, response.NewAPIError(response.CodeNeedsMFA, "MFA verification required", map[string]any{
				"mfa_token":         token,
				"expires_in":        mfachallenge.ExpiresInSeconds,
				"purpose":           mfachallenge.PurposeLogin,
				"available_factors": decision.Available,
			}))
			return
		}
	}
	delivery, err := deliverLogin(ctx, r.sessionIss, tenantID, subject, in.Authorization.toBinding(), r.issuer, r.cookieSecure(req))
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
