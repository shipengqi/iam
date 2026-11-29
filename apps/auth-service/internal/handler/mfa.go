package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// mfaVerifier 封装真实 MFA 校验：按租户与用户校验 TOTP/恢复码，并管理绑定。
// 用接口而非直接依赖 *mfa.Manager，便于测试与渐进接入。
type mfaVerifier interface {
	Verify(ctx context.Context, tenantID, userID, code string) error
	Enroll(ctx context.Context, tenantID, userID, accountName string) (*mfa.Enrollment, error)
}

// mfaSubjectResolver 从请求解析当前已认证用户：优先 SSO Cookie，其次 Bearer Token 由上游注入。
type mfaSubjectResolver interface {
	Resolve(req *http.Request) (tenantID, userID string, err error)
}

// ssoMfaSubject 基于 SSO Cookie 解析当前用户，复用 WebAuthn 的同等信任级别。
type ssoMfaSubject struct {
	sessions sso.Store
}

// NewMFASubject 构造基于 SSO Session 的 MFA 主体解析器。
func NewMFASubject(sessions sso.Store) mfaSubjectResolver { return &ssoMfaSubject{sessions: sessions} }

func (s *ssoMfaSubject) Resolve(req *http.Request) (string, string, error) {
	tenantID := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tenantID == "" {
		return "", "", response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil)
	}
	if s == nil || s.sessions == nil {
		return "", "", response.NewAPIError(response.CodeInternal, "SSO session store not configured", nil)
	}
	cookie, err := req.Cookie(ssoCookieName)
	if err != nil || cookie.Value == "" {
		return "", "", response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil)
	}
	sess, err := s.sessions.Get(req.Context(), tenantID, cookie.Value)
	if errors.Is(err, sso.ErrNoSession) {
		return "", "", response.NewAPIError(response.CodeUnauthorized, "SSO session invalid", nil)
	}
	if err != nil {
		return "", "", response.Internal(err)
	}
	return tenantID, sess.UserID, nil
}

func mfaError(err error) error {
	switch {
	case errors.Is(err, mfa.ErrNotEnrolled):
		return response.NewAPIError(response.CodeNotFound, "MFA is not enrolled for this user", nil)
	case errors.Is(err, mfa.ErrInvalidCode):
		return response.NewAPIError(response.CodeValidation, "invalid verification code", nil)
	default:
		return response.NewAPIError(response.CodeInternal, "MFA verification failed", nil)
	}
}

// verifyMfa 校验 TOTP 或一次性恢复码。用户身份来自 SSO Session（Cookie）或 X-User-ID（仅限带有效会话时）。
func (r *Router) verifyMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	if r.mfa == nil || r.mfaSubject == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal,
			"MFA verification is not connected yet", map[string]string{"next": "wire mfa.Manager.SecretStore"}))
		return
	}
	tenantID, userID, err := r.mfaSubject.Resolve(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}
	ctx := domain.WithTenant(req.Context(), tenantID)
	if err := r.mfa.Verify(ctx, tenantID, userID, code); err != nil {
		response.Fail(w, mfaError(err))
		return
	}
	response.OK(w, map[string]any{"verified": true})
}

// enrollMfa 为当前已登录用户绑定 TOTP，返回密钥与恢复码供前端展示。
func (r *Router) enrollMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	if r.mfa == nil || r.mfaSubject == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "MFA enrollment is not connected yet", nil))
		return
	}
	tenantID, userID, err := r.mfaSubject.Resolve(req)
	if err != nil {
		response.Fail(w, err)
		return
	}
	ctx := domain.WithTenant(req.Context(), tenantID)
	enrollment, err := r.mfa.Enroll(ctx, tenantID, userID, userID)
	if err != nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "MFA enrollment failed", nil))
		return
	}
	response.OK(w, enrollment)
}
