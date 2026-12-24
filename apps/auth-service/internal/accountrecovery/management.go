package accountrecovery

import (
	"context"
	"errors"
	"strconv"

	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// SendVerification is the management path: an authorized administrator needs
// an explicit failure if the notification cannot be durably queued. Public
// recovery responses keep their existing anti-enumeration semantics.
func (s *Service) SendVerification(ctx context.Context, userID, actorID string) error {
	tenantID, _ := domain.TenantIDFromContext(ctx)
	if _, err := s.admission.Admit(ctx, tenantID); err != nil {
		return err
	}
	if userID == "" || actorID == "" {
		return response.NewAPIError(response.CodeValidation, "user and actor are required", nil)
	}
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		// 「账号不存在」是管理面要明确回答的事实（404）；仓储的其它失败仍按
		// 状态不可用处理。旧实现一律折成 503，既让管理员拿不到正确语义，
		// 也让下面的 user == nil 分支永远不可达。
		if errors.Is(err, usecase.ErrUserNotFound) {
			return response.NewAPIError(response.CodeNotFound, "user not found", nil)
		}
		return response.NewAPIError(response.CodeStateUnavailable, "verification account is unavailable", nil)
	}
	if user == nil || user.TenantID != tenantID {
		return response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if !eligible(user, emailPresent) {
		return response.NewAPIError(response.CodeValidation, "account has no available email verification channel", nil)
	}
	if alreadyVerified(user) {
		return response.NewAPIError(response.CodeConflict, "email is already verified", nil)
	}
	// Record the administrator's intent before allowing any delivery side effect.
	if err := s.auditor.Record(ctx, notify.AuditEvent{
		ID: newID("aud"), TenantID: tenantID, ActorID: actorID,
		Action: "account.verification_requested", Resource: userID, Outcome: "success",
		Details: map[string]any{"purpose": string(PurposeEmailVerify), "channel": "email"},
	}); err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "verification audit is unavailable", nil)
	}
	token, err := s.issueToken(ctx, tenantID, PurposeEmailVerify, encodeEmailVerifySubject(user.ID, user.Email), s.verifyTTL)
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "verification delivery is unavailable", nil)
	}
	link, err := s.link(s.verifyPath, tenantID, token)
	if err != nil {
		return err
	}
	if err := s.deliver(ctx, tenantID, user, mail.KindEmailVerify, map[string]string{
		"link": link, "minutes": strconv.Itoa(int(s.verifyTTL.Minutes())),
	}); err != nil {
		s.record(ctx, tenantID, userID, "account.verification_sent", "failure", map[string]any{
			"purpose": string(PurposeEmailVerify), "channel": "email",
		})
		return response.NewAPIError(response.CodeStateUnavailable, "verification delivery is unavailable", nil)
	}
	return nil
}
