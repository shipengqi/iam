package service

import (
	"context"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"strings"
	"time"
)

type EmailVerificationRequester interface {
	Send(context.Context, string, string, string) error
}

func (s *UserService) SetEmailVerificationRequester(r EmailVerificationRequester) { s.verification = r }

func (s *UserService) ResendEmailVerification(ctx context.Context, id string) error {
	u, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if u.Email == "" || !u.CanAuthenticate() {
		return response.NewAPIError(response.CodeValidation, "account has no available email verification channel", nil)
	}
	if u.EmailVerifiedAt != nil {
		return response.NewAPIError(response.CodeConflict, "email is already verified", nil)
	}
	actorID, _ := domain.UserIDFromContext(ctx)
	if s.verification == nil || actorID == "" {
		return response.NewAPIError(response.CodeStateUnavailable, "email verification unavailable", nil)
	}
	return s.verification.Send(ctx, u.TenantID, u.ID, actorID)
}

// The expected email binds the administrator's confirmation to the address
// displayed in the console. Concurrent account edits cannot verify a new email.
func (s *UserService) MarkEmailVerified(ctx context.Context, id, email string) (*domain.User, error) {
	return s.account.Apply(ctx, id, AccountChange{
		Action: "account.email_verified_by_admin",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			if email == "" || u.Email != strings.ToLower(strings.TrimSpace(email)) {
				return false, response.NewAPIError(response.CodeConflict, "email changed; reload the account before confirming", nil)
			}
			if !u.CanAuthenticate() {
				return false, response.NewAPIError(response.CodeValidation, "account cannot authenticate", nil)
			}
			if u.EmailVerifiedAt != nil {
				return true, nil
			}
			now := time.Now().UTC()
			u.EmailVerifiedAt = &now
			return false, nil
		},
	})
}
