// Package authcompletion owns account validity, current policy and incomplete
// authentication transitions for every trusted authentication adapter.
package authcompletion

import (
	"context"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/pending"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type Authority interface {
	UserByID(context.Context, string) (*domain.User, error)
	Decide(context.Context, authn.Context, bool) (authn.Decision, error)
}

type Result struct {
	User     *domain.User
	Context  authn.Context
	Decision authn.Decision
}

type Module struct {
	authority  Authority
	challenges mfachallenge.Store
}

func New(authority Authority, challenges mfachallenge.Store) *Module {
	if authority == nil || challenges == nil {
		panic("authcompletion: authority and challenges are required")
	}
	return &Module{authority: authority, challenges: challenges}
}

func invalidEvidence() error {
	return response.NewAPIError(response.CodeUnauthorized, "authentication evidence is no longer valid; reauthenticate", nil)
}

func (m *Module) account(ctx context.Context, subject authn.Context) (*domain.User, authn.AccountState, error) {
	if subject.Validate() != nil {
		return nil, authn.AccountState{}, invalidEvidence()
	}
	if tenant, ok := domain.TenantIDFromContext(ctx); ok && tenant != subject.TenantID {
		return nil, authn.AccountState{}, invalidEvidence()
	}
	user, err := m.authority.UserByID(ctx, subject.UserID)
	if err != nil {
		return nil, authn.AccountState{}, err
	}
	if user == nil || user.ID != subject.UserID || user.TenantID != subject.TenantID {
		return nil, authn.AccountState{}, invalidEvidence()
	}
	return user, authn.AccountState{Active: user.CanAuthenticate(), CredentialVersion: user.CredentialVersion}, nil
}

// AuthorizeOriginal runs before consuming a factor or confirming enrollment.
func (m *Module) AuthorizeOriginal(ctx context.Context, subject authn.Context) error {
	_, state, err := m.account(ctx, subject)
	if err != nil {
		return err
	}
	if err := (authn.Completion{}).AuthorizeOriginal(subject, state); err != nil {
		return invalidEvidence()
	}
	return nil
}

// Finish never replaces the generation of existing evidence.
func (m *Module) Finish(ctx context.Context, subject authn.Context, binding *authtxn.Binding) (Result, error) {
	return m.finish(ctx, subject, binding, false, false)
}

// AfterConfirmation is only for a successfully confirmed new authenticator.
// Its caller must have authorized the original evidence before confirmation.
func (m *Module) AfterConfirmation(ctx context.Context, subject authn.Context, binding *authtxn.Binding) (Result, error) {
	return m.finish(ctx, subject, binding, true, false)
}

// RequireEnrollment is the verifier's explicit report that its factor is no
// longer usable. Current account/policy still must be readable before restriction.
func (m *Module) RequireEnrollment(ctx context.Context, subject authn.Context, binding *authtxn.Binding) error {
	_, err := m.finish(ctx, subject, binding, false, true)
	return err
}

func (m *Module) finish(ctx context.Context, subject authn.Context, binding *authtxn.Binding, confirmed, unavailableFactor bool) (Result, error) {
	user, state, err := m.account(ctx, subject)
	if err != nil {
		return Result{}, err
	}
	subject, err = (authn.Completion{}).Completed(subject, state, confirmed)
	if err != nil {
		return Result{}, invalidEvidence()
	}
	decision, err := m.authority.Decide(ctx, subject, user.MFARequired)
	if err != nil {
		return Result{}, err
	}
	if unavailableFactor {
		decision.State = authn.StateNeedsEnrollment
	}
	if !decision.Complete() {
		// ADR-0009 only accepts password + possession, or a current UV Passkey.
		// fed/UP + OTP cannot finish, so do not mint an unusable OTP/enrollment token.
		if !subject.Has(authn.MethodPassword) {
			available := make([]string, 0, 2)
			for _, factor := range decision.Available {
				if factor == authn.FactorPassword || factor == authn.FactorWebAuthn {
					available = append(available, factor)
				}
			}
			code, message := response.CodeUnauthorized, "use local password authentication or a UV Passkey to satisfy the current policy"
			if len(available) == 0 {
				code, message = response.CodeForbidden, "no available local authentication method can satisfy the policy; contact an identity administrator"
			}
			return Result{}, response.NewAPIError(code, message, map[string]any{"reauthentication_required": true, "available_factors": available})
		}
		return Result{}, pending.Begin(ctx, m.challenges, subject, binding, decision)
	}
	return Result{User: user, Context: subject, Decision: decision}, nil
}
