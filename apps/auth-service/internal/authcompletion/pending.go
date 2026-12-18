package authcompletion

import (
	"context"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// beginPending converts an incomplete authentication decision into a restricted
// challenge transaction and returns a 401 APIError carrying mfa_token, purpose,
// expires_in, and available_factors.
//
// decision.State == StateCompleted is a caller bug and fails closed with 500.
func beginPending(ctx context.Context, challenges mfachallenge.Store, subject authn.Context,
	binding *authtxn.Binding, decision authn.Decision) error {
	spec, ok := pendingMapping[decision.State]
	if !ok || challenges == nil {
		return response.NewAPIError(response.CodeInternal,
			"pending login requires an incomplete decision and a challenge store", nil)
	}
	issued, err := challenges.IssueTransaction(ctx, mfachallenge.Challenge{
		TenantID:          subject.TenantID,
		UserID:            subject.UserID,
		CredentialVersion: subject.CredentialVersion,
		Purpose:           spec.purpose,
		Methods:           subject.Methods,
		AuthTime:          subject.AuthTime,
		UserVerified:      subject.UserVerified,
		Binding:           binding,
	})
	if err != nil {
		return err
	}
	return response.NewAPIError(spec.code, spec.message, map[string]any{
		"mfa_token":         issued.Token,
		"expires_in":        issued.ExpiresIn,
		"purpose":           spec.purpose,
		"available_factors": spec.factors(decision),
	})
}

type pendingSpec struct {
	purpose string
	code    string
	message string
	factors func(authn.Decision) []string
}

func bindableFactors(authn.Decision) []string {
	return []string{authn.FactorTOTP, authn.FactorWebAuthn}
}

func availableFactors(d authn.Decision) []string {
	return append([]string(nil), d.Available...)
}

var pendingMapping = map[authn.State]pendingSpec{
	authn.StateNeedsFactor: {
		purpose: mfachallenge.PurposeLogin,
		code:    response.CodeNeedsMFA,
		message: "MFA verification required",
		factors: availableFactors,
	},
	authn.StateNeedsEnrollment: {
		purpose: mfachallenge.PurposeEnroll,
		code:    response.CodeMFAEnrollmentRequired,
		message: "multi-factor authentication must be bound before this account can sign in",
		factors: bindableFactors,
	},
	authn.StateNeedsRecovery: {
		purpose: mfachallenge.PurposeEnroll,
		code:    response.CodeMFARecoveryRequired,
		message: "recovery code accepted; rebind an authenticator to finish signing in",
		factors: bindableFactors,
	},
}
