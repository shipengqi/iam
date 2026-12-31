package selfservice

import (
	"context"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/authcompletion"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// ReissuedSession carries a rotated session and its current policy assurance.
type ReissuedSession struct {
	Issued    sessionissue.Issued
	Assurance string
}

func (m *Module) checkBudget(ctx context.Context, tenantID, userID string) error {
	allowed, err := m.limiter.Allow(ctx, ratelimit.ScopeMFAStepUp, tenantID+":"+userID)
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable,
			"rate limiter unavailable", map[string]any{"scope": ratelimit.ScopeMFAStepUp})
	}
	if !allowed {
		return response.NewAPIError(response.CodeTooManyRequests,
			"too many verification attempts", map[string]any{"scope": ratelimit.ScopeMFAStepUp})
	}
	return nil
}

// enrollmentGuard runs before any pending or active factor is changed.
func (m *Module) enrollmentGuard(ctx context.Context, session *sso.Session) error {
	if err := requireSession(session); err != nil {
		return err
	}
	if err := m.RequireRecentAuth(session.AuthContext()); err != nil {
		return err
	}
	if err := m.checkBudget(ctx, session.TenantID, session.UserID); err != nil {
		return err
	}
	if _, err := m.sessionIss.Admit(ctx, session.TenantID); err != nil {
		return err
	}
	if err := m.completion.AuthorizeOriginal(ctx, session.AuthContext()); err != nil {
		return err
	}
	return m.completion.CheckFactorAllowed(ctx, session.TenantID, session.UserID, domain.OrgMFAFactorTOTP)
}

// EnrollTOTP replaces only the pending factor. Active factors and the credential
// generation remain valid until confirmation; secrets never enter the audit.
func (m *Module) EnrollTOTP(ctx context.Context, session *sso.Session) (*mfa.Enrollment, error) {
	if err := requireSession(session); err != nil {
		return nil, err
	}
	ctx = domain.WithTenant(ctx, session.TenantID)
	if err := m.enrollmentGuard(ctx, session); err != nil {
		return nil, err
	}
	var enrollment *mfa.Enrollment
	err := m.tx.Run(ctx, Mutation{
		TenantID: session.TenantID, UserID: session.UserID,
		Action: "account.mfa_enrolled", Resource: "authenticator",
		Details: map[string]any{"kind": "totp", "source": "self_service"},
	}, func(txctx context.Context) error {
		if err := m.completion.AuthorizeOriginal(txctx, session.AuthContext()); err != nil {
			return err
		}
		var err error
		enrollment, err = m.mfa.Enroll(txctx, session.TenantID, session.UserID, session.UserID)
		return mfaError(err)
	})
	if err != nil {
		return nil, err
	}
	return enrollment, nil
}

// ConfirmTOTP activates a pending factor, advances the generation and records
// the audit in one transaction. Current-factor verification is in that same
// transaction so a rejected confirmation does not consume the old TOTP step.
func (m *Module) ConfirmTOTP(ctx context.Context, session *sso.Session, currentCode, code string, secure bool) (ReissuedSession, error) {
	if err := requireSession(session); err != nil {
		return ReissuedSession{}, err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return ReissuedSession{}, response.NewAPIError(response.CodeValidation, "code is required", nil)
	}
	ctx = domain.WithTenant(ctx, session.TenantID)
	if err := m.enrollmentGuard(ctx, session); err != nil {
		return ReissuedSession{}, err
	}
	var completed authcompletion.Result
	err := m.tx.Run(ctx, Mutation{
		TenantID: session.TenantID, UserID: session.UserID,
		Action: "account.mfa_confirmed", Resource: "authenticator",
		Details: map[string]any{"kind": "totp", "source": "self_service"},
	}, func(txctx context.Context) error {
		original := session.AuthContext()
		if err := m.completion.AuthorizeOriginal(txctx, original); err != nil {
			return err
		}
		if err := m.completion.CheckFactorAllowed(txctx, session.TenantID, session.UserID, domain.OrgMFAFactorTOTP); err != nil {
			return err
		}
		status, err := m.mfa.Status(txctx, session.TenantID, session.UserID)
		if err != nil {
			return mfaError(err)
		}
		if status.Enabled {
			currentCode = strings.TrimSpace(currentCode)
			if currentCode == "" {
				return response.NewAPIError(response.CodeValidation,
					"current_code is required to replace an existing authenticator", nil)
			}
			if err := m.mfa.VerifyTOTPOnly(txctx, session.TenantID, session.UserID, currentCode); err != nil {
				return mfaError(err)
			}
		}
		if err := m.mfa.Confirm(txctx, session.TenantID, session.UserID, code); err != nil {
			return mfaError(err)
		}
		next := original.Without(authn.MethodRecoveryCode).Verified(authn.MethodTOTP, m.now(), false)
		completed, err = m.completion.AfterConfirmation(txctx, next, nil)
		return err
	})
	if err != nil {
		return ReissuedSession{}, err
	}
	return m.rotate(ctx, session, completed, true, secure)
}

// StepUp verifies the factor, rechecks current policy and rotates this session.
// It never clears an unrelated login transaction or advances the generation.
func (m *Module) StepUp(ctx context.Context, session *sso.Session, code string, secure bool) (ReissuedSession, error) {
	if err := requireSession(session); err != nil {
		return ReissuedSession{}, err
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return ReissuedSession{}, response.NewAPIError(response.CodeValidation, "code is required", nil)
	}
	ctx = domain.WithTenant(ctx, session.TenantID)
	if err := m.checkBudget(ctx, session.TenantID, session.UserID); err != nil {
		return ReissuedSession{}, err
	}
	original := session.AuthContext()
	if err := m.completion.AuthorizeOriginal(ctx, original); err != nil {
		return ReissuedSession{}, err
	}
	method, err := m.mfa.VerifyFactor(ctx, session.TenantID, session.UserID, code)
	if err != nil {
		return ReissuedSession{}, mfaError(err)
	}
	completed, err := m.completion.Finish(ctx, original.Verified(method, m.now(), false), nil)
	if err != nil {
		return ReissuedSession{}, err
	}
	return m.rotate(ctx, session, completed, false, secure)
}

func (m *Module) rotate(ctx context.Context, base *sso.Session, completed authcompletion.Result, transition, secure bool) (ReissuedSession, error) {
	ticket, err := m.sessionIss.Admit(ctx, base.TenantID)
	if err != nil {
		return ReissuedSession{}, err
	}
	issued, err := m.sessionIss.Rotate(ctx, ticket, base, completed.Context, secure)
	if err != nil {
		return ReissuedSession{}, err
	}
	if transition {
		m.sessionIss.PruneStaleSessions(ctx, base.TenantID, base.UserID, completed.Context.CredentialVersion)
	}
	return ReissuedSession{Issued: issued, Assurance: completed.Decision.Assurance}, nil
}
