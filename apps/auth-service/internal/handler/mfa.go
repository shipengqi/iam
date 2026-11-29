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

// mfaSubjectResolver 由统一的 SubjectResolver 满足：MFA 只接受 SSO 会话信任级别。
type mfaSubjectResolver interface {
	Resolve(req *http.Request, policy SubjectPolicy) (*Subject, *response.APIError)
}

// NewMFASubject 构造 MFA 主体解析器，委托给认证域统一的 SubjectResolver。
// 保留此构造函数以兼容现有装配与测试；信任规则集中在其 implementation 中。
func NewMFASubject(sessions sso.Store) mfaSubjectResolver {
	return NewSubjectResolver(sessions, nil)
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
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	tenantID, userID := subject.TenantID, subject.UserID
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
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	tenantID, userID := subject.TenantID, subject.UserID
	ctx := domain.WithTenant(req.Context(), tenantID)
	enrollment, err := r.mfa.Enroll(ctx, tenantID, userID, userID)
	if err != nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "MFA enrollment failed", nil))
		return
	}
	response.OK(w, enrollment)
}
