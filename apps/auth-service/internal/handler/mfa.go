package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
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

// mfaSubjectResolver 由统一的 SubjectResolver 满足：MFA step-up 只接受 SSO 会话信任级别。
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
		// 账户被要求 MFA 但未绑定因子：保持 fail-closed，同时给出可诊断的 400，
		// 而不是裸 404 或被吞成 500。首登死锁是本轮已知限制，不扩大 enrollment 策略范围。
		return response.NewAPIError(response.CodeMFANotEnrolled,
			"账户需要 MFA 但未绑定因子，请联系管理员完成因子绑定", nil)
	case errors.Is(err, mfa.ErrInvalidCode):
		return response.NewAPIError(response.CodeValidation, "invalid verification code", nil)
	default:
		return response.NewAPIError(response.CodeInternal, "MFA verification failed", nil)
	}
}

func invalidMFAChallenge() error {
	return response.NewAPIError(response.CodeInvalidMFAChallenge, "invalid or expired MFA challenge", nil)
}

// verifyMfa 校验 TOTP 或一次性恢复码，接受两种互斥身份来源：
//   - mfa_token 非空：登录阶段挑战路径。先原子消费（防重放）→ 校验挑战租户 → 验证因子 →
//     建立 SSO Session + 下发 iam_sso Cookie，返回 {verified,user_id,expires_at}。
//   - mfa_token 为空：既有 SSO Session step-up 路径，身份来自 Cookie，不新建会话，
//     返回 {verified:true}，行为保持不变。
func (r *Router) verifyMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	if r.mfa == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal,
			"MFA verification is not connected yet", map[string]string{"next": "wire mfa.Manager.SecretStore"}))
		return
	}
	var in struct {
		Code     string `json:"code"`
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := decodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	mfaToken := strings.TrimSpace(in.MFAToken)

	if mfaToken != "" {
		r.verifyMfaWithChallenge(w, req, code, mfaToken)
		return
	}

	// step-up：身份来自 SSO Session；不消费任何挑战，也不新建会话。
	if r.mfaSubject == nil {
		response.Fail(w, response.NewAPIError(response.CodeInternal, "MFA subject resolver is not connected yet", nil))
		return
	}
	subject, apiErr := r.mfaSubject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	tenantID, userID := subject.TenantID, subject.UserID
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

// verifyMfaWithChallenge 是登录阶段挑战路径。关键顺序：先 Consume，任何存储错误
// 都在调用 mfa.Verify 之前原样透传，绝不被 mfaError 吞成 500。
func (r *Router) verifyMfaWithChallenge(w http.ResponseWriter, req *http.Request, code, mfaToken string) {
	if r.challenges == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable,
			"MFA challenge store not configured", nil))
		return
	}
	tenantID := strings.TrimSpace(req.Header.Get("X-Tenant-ID"))
	if tenantID == "" {
		response.Fail(w, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID header is required", nil))
		return
	}
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}

	challenge, err := r.challenges.Consume(req.Context(), mfaToken)
	if err != nil {
		r.failChallengeConsume(w, err)
		return
	}
	// 挑战绑定的是服务端写入的租户；header 伪造不得越权定位他人用户。
	if challenge.TenantID != tenantID {
		response.Fail(w, invalidMFAChallenge())
		return
	}

	ctx := domain.WithTenant(req.Context(), tenantID)
	if err := r.mfa.Verify(ctx, tenantID, challenge.UserID, code); err != nil {
		response.Fail(w, mfaError(err))
		return
	}

	if r.sessions == nil || r.admission == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable,
			"SSO session store or tenant admission not configured", nil))
		return
	}
	adm, err := r.admission.Admit(ctx, tenantID)
	if err != nil {
		response.Fail(w, err) // 403/503 原样上抛，fail-closed。
		return
	}
	policy := adm.Config().Auth
	if !policy.SSOEnabled {
		response.Fail(w, response.NewAPIError(response.CodeForbidden, "SSO is disabled for this tenant", nil))
		return
	}
	ttl := time.Duration(policy.SSOSessionTTL) * time.Second
	sess, err := r.sessions.Create(ctx, tenantID, challenge.UserID, ttl)
	if err != nil {
		response.Fail(w, err)
		return
	}
	writeSSOSession(w, req, sess.ID, policy.SSOSessionTTL)
	response.OK(w, map[string]any{
		"verified": true, "user_id": challenge.UserID, "expires_at": sess.ExpiresAt,
	})
}

// failChallengeConsume 把消费失败映射为精确错误：
// ErrInvalidChallenge → 401 统一文案；*APIError 原样透传；未知错误 fail-closed 503。
func (r *Router) failChallengeConsume(w http.ResponseWriter, err error) {
	if errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		response.Fail(w, invalidMFAChallenge())
		return
	}
	if api, ok := err.(*response.APIError); ok {
		response.Fail(w, api)
		return
	}
	response.Fail(w, response.NewAPIError(response.CodeStateUnavailable,
		"MFA challenge store temporarily unavailable", map[string]any{"reason": err.Error()}))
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
