package authcompletion

import (
	"context"
	"errors"
	"fmt"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// Delivery contains only the completed credentials and their public response.
type Delivery struct {
	UserID       string
	Done         sessionissue.Completion
	AuthorizeURL string
}

// FactorResult is trusted evidence produced by an authentication factor adapter.
// Enrollment marks a successfully confirmed new authenticator. Unavailable
// reports a factor that can no longer be used and requires restricted enrollment.
type FactorResult struct {
	Context     authn.Context
	Enrollment  bool
	Unavailable bool
}

// Factor verifies a pending challenge. It runs only after admission, purpose,
// tenant and original evidence checks, and never for a verified-result retry.
type Factor func(context.Context, mfachallenge.Challenge) (FactorResult, error)

// Terminal marks factor failures for which retrying cannot restore authority.
func Terminal(err error) error { return terminalError{err} }

type terminalError struct{ error }

func (e terminalError) Unwrap() error { return e.error }

func invalidChallenge() error {
	return response.NewAPIError(response.CodeInvalidMFAChallenge, "invalid or expired MFA challenge", nil)
}

func challengeError(err error) error {
	if errors.Is(err, mfachallenge.ErrInvalidChallenge) {
		return invalidChallenge()
	}
	var api *response.APIError
	if errors.As(err, &api) {
		return api
	}
	return response.NewAPIError(response.CodeStateUnavailable, "MFA challenge store temporarily unavailable", map[string]any{"reason": "backend_unavailable"})
}

// ErrChallengeTenantMismatch lets transports retain their public rejection
// envelope while all binding checks remain inside completion.
var ErrChallengeTenantMismatch = errors.New("authcompletion: challenge tenant mismatch")

func checkBinding(ch mfachallenge.Challenge, tenantID, purpose string) error {
	if ch.TenantID != tenantID {
		return fmt.Errorf("%w: %w", ErrChallengeTenantMismatch, response.NewAPIError(response.CodeForbidden, "MFA challenge belongs to another tenant", nil))
	}
	actual := ch.PurposeOrDefault()
	if actual != mfachallenge.PurposeLogin && actual != mfachallenge.PurposeEnroll {
		return invalidChallenge()
	}
	if purpose != "" && actual != purpose {
		return response.NewAPIError(response.CodeUnauthorized, "MFA challenge purpose mismatch", nil)
	}
	return nil
}

// InspectPending admits the tenant and validates the purpose and authority of a
// nonterminal pending action. It leaves the token usable by its rightful owner.
func (m *Module) InspectPending(ctx context.Context, tenantID, token, purpose string) (mfachallenge.Challenge, error) {
	if m.issuer == nil {
		return mfachallenge.Challenge{}, response.NewAPIError(response.CodeStateUnavailable, "login completion is not configured", nil)
	}
	ticket, err := m.issuer.Admit(ctx, tenantID)
	if err != nil {
		return mfachallenge.Challenge{}, err
	}
	ch, err := m.peek(ctx, ticket.TenantID(), token, purpose)
	if err != nil {
		return mfachallenge.Challenge{}, err
	}
	if err := m.AuthorizeOriginal(domain.WithTenant(ctx, ticket.TenantID()), ch.AuthContext()); err != nil {
		return mfachallenge.Challenge{}, err
	}
	return ch, nil
}

func (m *Module) peek(ctx context.Context, tenantID, token, purpose string) (mfachallenge.Challenge, error) {
	ch, err := m.challenges.Inspect(ctx, token)
	if err != nil {
		return mfachallenge.Challenge{}, challengeError(err)
	}
	if err := checkBinding(ch, tenantID, purpose); err != nil {
		return mfachallenge.Challenge{}, err
	}
	return ch, nil
}

// CompletePending owns the pending transaction from admission through delivery.
// purpose is empty only for TOTP verify, which accepts login and enrollment.
func (m *Module) CompletePending(ctx context.Context, tenantID, token, purpose string, secure bool, verify Factor) (Delivery, error) {
	if m.issuer == nil || verify == nil {
		return Delivery{}, response.NewAPIError(response.CodeStateUnavailable, "login completion is not configured", nil)
	}
	ticket, err := m.issuer.Admit(ctx, tenantID)
	if err != nil {
		return Delivery{}, err
	}
	ctx = domain.WithTenant(ctx, ticket.TenantID())
	if _, err := m.peek(ctx, ticket.TenantID(), token, purpose); err != nil {
		return Delivery{}, err
	}
	ch, err := m.challenges.Consume(ctx, token)
	if err != nil {
		return Delivery{}, challengeError(err)
	}
	if err := checkBinding(ch, ticket.TenantID(), purpose); err != nil {
		return Delivery{}, err
	}
	// Even a verified enrollment retry must retain its recorded generation. It
	// cannot borrow a later account generation through AfterConfirmation.
	if err := m.AuthorizeOriginal(ctx, ch.AuthContext()); err != nil {
		return Delivery{}, err
	}
	result := FactorResult{Context: ch.AuthContext()}
	if !ch.Verified {
		result, err = verify(ctx, ch)
		if err != nil {
			return Delivery{}, m.retry(ctx, ch, err)
		}
	}
	if result.Unavailable {
		return Delivery{}, m.RequireEnrollment(ctx, ch.AuthContext(), ch.Binding)
	}
	var completed Result
	if result.Enrollment && !ch.Verified {
		completed, err = m.AfterConfirmation(ctx, result.Context, ch.Binding)
	} else {
		completed, err = m.Finish(ctx, result.Context, ch.Binding)
	}
	if err != nil {
		return Delivery{}, err
	}
	subject := completed.Context
	verified := ch
	verified.Methods, verified.AuthTime = subject.Methods, subject.AuthTime
	verified.UserVerified, verified.CredentialVersion = subject.UserVerified, subject.CredentialVersion
	if err := m.challenges.MarkVerified(ctx, token, verified); err != nil {
		return Delivery{}, err
	}
	delivery, err := m.deliver(ctx, ticket, subject, ch.Binding, secure)
	if err != nil {
		return Delivery{}, err
	}
	_ = m.challenges.Clear(ctx, token)
	return delivery, nil
}

func (m *Module) retry(ctx context.Context, ch mfachallenge.Challenge, cause error) error {
	var terminal terminalError
	if errors.As(cause, &terminal) {
		return terminal.error
	}
	if ch.Attempts+1 >= ch.AttemptsLimit() {
		return invalidChallenge()
	}
	ch.Attempts++
	ch.Verified = false
	issued, err := m.challenges.Reissue(ctx, ch)
	if err != nil {
		return challengeError(err)
	}
	var api *response.APIError
	if !errors.As(cause, &api) {
		api = response.NewAPIError(response.CodeStateUnavailable, "authentication factor temporarily unavailable", nil)
	}
	// Retain existing diagnostic details and never mutate an error shared by
	// adapters or concurrent requests.
	copy := *api
	details := map[string]any{}
	if original, ok := api.Details.(map[string]any); ok {
		for key, value := range original {
			details[key] = value
		}
	}
	details["mfa_token"], details["attempts_left"] = issued.Token, issued.AttemptsLeft
	copy.Details = details
	return &copy
}

// DeliverFresh audits and delivers evidence already judged by Finish (password)
// or judges it here (WebAuthn/federation) via CompleteFresh.
func (m *Module) DeliverFresh(ctx context.Context, subject authn.Context, binding *authtxn.Binding, secure bool) (Delivery, error) {
	if m.issuer == nil {
		return Delivery{}, response.NewAPIError(response.CodeStateUnavailable, "login completion is not configured", nil)
	}
	ticket, err := m.issuer.Admit(ctx, subject.TenantID)
	if err != nil {
		return Delivery{}, err
	}
	return m.deliver(ctx, ticket, subject, binding, secure)
}

func (m *Module) CompleteFresh(ctx context.Context, subject authn.Context, binding *authtxn.Binding, secure bool) (Result, Delivery, error) {
	if m.issuer == nil {
		return Result{}, Delivery{}, response.NewAPIError(response.CodeStateUnavailable, "login completion is not configured", nil)
	}
	ticket, err := m.issuer.Admit(ctx, subject.TenantID)
	if err != nil {
		return Result{}, Delivery{}, err
	}
	completed, err := m.Finish(ctx, subject, binding)
	if err != nil {
		return Result{}, Delivery{}, err
	}
	delivery, err := m.deliver(ctx, ticket, completed.Context, binding, secure)
	return completed, delivery, err
}

func (m *Module) deliver(ctx context.Context, ticket sessionissue.Ticket, subject authn.Context, binding *authtxn.Binding, secure bool) (Delivery, error) {
	if err := m.AuditLogin(ctx, subject); err != nil {
		return Delivery{}, err
	}
	done, err := m.issuer.Complete(ctx, ticket, subject, binding, secure)
	if err != nil {
		return Delivery{}, err
	}
	delivery := Delivery{UserID: subject.UserID, Done: done}
	if done.Transaction != "" && binding != nil {
		delivery.AuthorizeURL = done.AuthorizeURL(m.issuerURL, ticket.TenantID(), *binding)
	}
	return delivery, nil
}
