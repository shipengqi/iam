package handler

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"time"
)

// MFAVerifier 封装登录期 MFA 校验与绑定：按租户与用户校验 TOTP/恢复码、注册并确认。
type MFAVerifier interface {
	Verify(ctx context.Context, tenantID, userID, code string) error
	// VerifyFactor 返回本次真实使用的认证方法（otp / recovery）。
	// 恢复码只允许进入受限恢复，因此调用方必须能区分两者。
	VerifyFactor(ctx context.Context, tenantID, userID, code string) (string, error)
	Enroll(ctx context.Context, tenantID, userID, accountName string) (*mfa.Enrollment, error)
	// Confirm 确认待确认认证器并原子激活（递增凭据代际）。
	Confirm(ctx context.Context, tenantID, userID, code string) error
	// Status 返回当前权威 TOTP 状态（是否已有 active/pending 认证器）。
	Status(ctx context.Context, tenantID, userID string) (mfa.Status, error)
	// VerifyTOTPOnly 校验当前 active TOTP 动态码（不接受恢复码），
	// 用于替换已有认证器前的当前因子确认。
	VerifyTOTPOnly(ctx context.Context, tenantID, userID, code string) error
}

// mfaError 把因子校验错误映射为精确响应。
//
// 已知业务错误（未绑定/验证码错误）保持 4xx 可诊断；其余一律 503 ——
// 认证器状态、时间步使用状态或恢复码消费结果无法确认时，既不能报 500
// （暗示代码缺陷），也不能报 400（暗示用户输错），更不能降级为密码认证。
func mfaError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, mfa.ErrNotEnrolled):
		return response.NewAPIError(response.CodeMFANotEnrolled,
			"no usable authenticator for this account", nil)
	case errors.Is(err, mfa.ErrInvalidCode):
		return response.NewAPIError(response.CodeValidation, "invalid verification code", nil)
	default:
		var api *response.APIError
		if errors.As(err, &api) {
			return api
		}
		return response.NewAPIError(response.CodeStateUnavailable,
			"authenticator state temporarily unavailable",
			map[string]any{"reason": "verification_state_unknown"})
	}
}

func invalidMFAChallenge() error {
	return response.NewAPIError(response.CodeInvalidMFAChallenge, "invalid or expired MFA challenge", nil)
}

// failComplete 把完成路径的错误交给 HTTP surface；成功路径由模块自己渲染。
func (r *Router) failComplete(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	response.Fail(w, err)
	return true
}

// verifyMfa 接受两种互斥身份来源：
//   - mfa_token 非空：登录阶段待完成事务路径（可能停在「还差因子」或「受限绑定」）；
//   - mfa_token 为空：既有 SSO 会话补充认证（step-up）路径，身份来自 Cookie。
func (r *Router) verifyMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in struct {
		Code     string `json:"code"`
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	mfaToken := strings.TrimSpace(in.MFAToken)

	if mfaToken != "" {
		r.verifyMfaTransaction(w, req, code, mfaToken)
		return
	}
	r.verifyMfaStepUp(w, req, code)
}

// verifyMfaStepUp 在既有会话上补充认证，并把新证据写回会话。
//
// 只返回 {verified:true} 会让「验证成功」停留在响应里：会话仍然只证明密码，
// 后续 authorize/资源访问看到的还是旧保证。因此成功即重签会话（代际与证据同源）。
func (r *Router) verifyMfaStepUp(w http.ResponseWriter, req *http.Request, code string) {
	// 先解析主体：未登录/会话无效应当是 401，而不是「签发器未装配」的 500。
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	sess := subject.Session
	ctx := withRequestDevice(domain.WithTenant(req.Context(), subject.TenantID), req)
	reissued, err := r.selfService.StepUp(ctx, sess, code, r.surface.CookieSecure(req))
	if r.failComplete(w, err) {
		return
	}
	writeReissuedSession(w, reissued, map[string]any{"verified": true})
}

// verifyMfaTransaction adapts TOTP/recovery verification to common completion.
func (r *Router) verifyMfaTransaction(w http.ResponseWriter, req *http.Request, code, token string) {
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}
	r.completeTOTP(w, req, code, token, "")
}

func (r *Router) completeTOTP(w http.ResponseWriter, req *http.Request, code, token, purpose string) {
	ctx := withRequestDevice(req.Context(), req)
	delivery, err := r.completionModule.CompletePending(ctx, r.surface.TenantID(req), token, purpose, r.surface.CookieSecure(req),
		func(ctx context.Context, ch mfachallenge.Challenge) (authcompletion.FactorResult, error) {
			if ch.PurposeOrDefault() == mfachallenge.PurposeEnroll {
				if err := r.completionModule.CheckFactorAllowed(ctx, ch.TenantID, ch.UserID, domain.OrgMFAFactorTOTP); err != nil {
					return authcompletion.FactorResult{}, authcompletion.Terminal(err)
				}
				if err := r.mfa.Confirm(ctx, ch.TenantID, ch.UserID, code); err != nil {
					return authcompletion.FactorResult{}, mfaError(err)
				}
				subject := ch.AuthContext().Without(authn.MethodRecoveryCode).Verified(authn.MethodTOTP, time.Now().UTC(), false)
				return authcompletion.FactorResult{Context: subject, Enrollment: true}, nil
			}
			method, err := r.mfa.VerifyFactor(ctx, ch.TenantID, ch.UserID, code)
			if errors.Is(err, mfa.ErrNotEnrolled) {
				return authcompletion.FactorResult{Unavailable: true}, nil
			}
			if err != nil {
				return authcompletion.FactorResult{}, mfaError(err)
			}
			return authcompletion.FactorResult{Context: ch.AuthContext().Verified(method, time.Now().UTC(), false)}, nil
		})
	if errors.Is(err, authcompletion.ErrChallengeTenantMismatch) {
		err = invalidMFAChallenge()
	}
	if r.failComplete(w, err) {
		return
	}
	writeLoginDelivery(w, delivery, map[string]any{"verified": true})
}

func writeReissuedSession(w http.ResponseWriter, reissued selfservice.ReissuedSession, extra map[string]any) {
	reissued.Issued.Write(w)
	data := map[string]any{"assurance": reissued.Assurance, "expires_at": reissued.Issued.Session.ExpiresAt}
	for k, v := range extra {
		data[k] = v
	}
	response.OK(w, data)
}

// enrollMfa 为当前主体绑定 TOTP，返回密钥与恢复码供前端展示。
//
// 接受两种身份来源：已登录会话（普通绑定）与受限事务（首登强制绑定/恢复重绑）。
// 受限事务只能执行绑定动作，绑定本身不产生任何登录凭据。
func (r *Router) enrollMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in struct {
		MFAToken string `json:"mfa_token,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	tenantID, userID, session, err := r.enrollmentSubject(req, in.MFAToken)
	if err != nil {
		response.Fail(w, err)
		return
	}
	ctx := domain.WithTenant(req.Context(), tenantID)
	var enrollment *mfa.Enrollment
	if session != nil {
		enrollment, err = r.selfService.EnrollTOTP(ctx, session)
	} else {
		if err = r.auth.Completion().CheckFactorAllowed(ctx, tenantID, userID, domain.OrgMFAFactorTOTP); err == nil {
			enrollment, err = r.mfa.Enroll(ctx, tenantID, userID, userID)
			err = mfaError(err)
		}
	}
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, enrollment)
}

// enrollmentSubject 解析「谁在绑定认证器」：受限事务优先，其次已登录会话。
//
// 受限事务与 verify/confirm 走同一套前置校验：租户准入 → 事务归属比对 →
// 原认证代际仍然有效。绑定虽然不交付任何凭据，但它会改写账号的认证器状态，
// 因此旧事务不能借新的账号状态继续绑定，header 伪造也不能越权定位他人用户。
func (r *Router) enrollmentSubject(req *http.Request, mfaToken string) (string, string, *sso.Session, error) {
	if mfaToken != "" {
		challenge, err := r.completionModule.InspectPending(req.Context(), r.surface.TenantID(req), mfaToken, mfachallenge.PurposeEnroll)
		if errors.Is(err, authcompletion.ErrChallengeTenantMismatch) {
			err = invalidMFAChallenge()
		}
		if err != nil {
			return "", "", nil, err
		}
		return challenge.TenantID, challenge.UserID, nil, nil
	}
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		return "", "", nil, apiErr
	}
	if subject.Session == nil {
		return "", "", nil, response.NewAPIError(response.CodeUnauthorized, "SSO session required", nil)
	}
	return subject.TenantID, subject.UserID, subject.Session, nil
}

// confirmMfa 确认待确认认证器（首码校验）。
//
// 会话路径：确认后凭据代际递增，旧会话随即失效，因此必须用新的认证事实重签。
// 受限路径：确认即完成受限事务，按当前策略判定后交付。
func (r *Router) confirmMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	var in struct {
		Code        string `json:"code"`
		CurrentCode string `json:"current_code,omitempty"`
		MFAToken    string `json:"mfa_token,omitempty"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	code := strings.TrimSpace(in.Code)
	if code == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "code is required", nil))
		return
	}

	if in.MFAToken != "" {
		r.completeTOTP(w, req, code, strings.TrimSpace(in.MFAToken), mfachallenge.PurposeEnroll)
		return
	}

	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	ctx := withRequestDevice(domain.WithTenant(req.Context(), subject.TenantID), req)
	reissued, err := r.selfService.ConfirmTOTP(ctx, subject.Session,
		in.CurrentCode, code, r.surface.CookieSecure(req))
	if r.failComplete(w, err) {
		return
	}
	writeReissuedSession(w, reissued, map[string]any{"confirmed": true})
}

// mfaStatus 返回当前登录用户的权威 TOTP 状态与剩余恢复码数量（不含密钥或恢复码明文）。
func (r *Router) mfaStatus(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	status, err := r.selfService.MFAStatus(req.Context(), subject.Session)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, status)
}

// disableMfa 允许已登录用户在提供当前 TOTP 动态码确认后自助关闭 TOTP。
func (r *Router) disableMfa(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	ctx := withRequestDevice(req.Context(), req)
	done, err := r.selfService.DisableTOTP(ctx, subject.Session, in.Code, r.surface.CookieSecure(req))
	if err != nil {
		response.Fail(w, err)
		return
	}
	done.Write(w)
	data := map[string]any{"disabled": true}
	if done.Session != nil {
		data["expires_at"] = done.Session.Session.ExpiresAt
	}
	response.OK(w, data)
}

// regenerateRecoveryCodes 在验证当前 TOTP 动态码后撤销旧恢复码并生成新批次。
func (r *Router) regenerateRecoveryCodes(c *gin.Context) {
	w, req := c.Writer, c.Request
	subject, apiErr := r.subject.Resolve(req, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(w, apiErr)
		return
	}
	var in struct {
		Code string `json:"code"`
	}
	if err := r.surface.DecodeJSON(req, &in); err != nil {
		response.Fail(w, err)
		return
	}
	codes, err := r.selfService.RegenerateRecoveryCodes(req.Context(), subject.Session, in.Code)
	if err != nil {
		response.Fail(w, err)
		return
	}
	response.OK(w, map[string]any{"recovery_codes": codes})
}
