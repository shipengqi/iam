// Package authcompletion owns account validity, current policy, factor
// enrollment policy, durable login audit, and incomplete authentication
// transitions for every trusted authentication adapter.
package authcompletion

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type Authority interface {
	UserByID(context.Context, string) (*domain.User, error)
	Decide(context.Context, authn.Context, bool) (authn.Decision, error)
	// AllowedFactors returns the effective allowed MFA factors for this user
	// under current tenant and organization policies. Read errors and empty
	// multi-org intersections fail closed with 503.
	AllowedFactors(ctx context.Context, tenantID, userID string) ([]string, error)
	// RecordLoginOnComplete 在认证判定完成后记录本次登录时间。
	// 它是展示/审计事实，不参与授权判定：写入失败只告警，不使已完成的认证失败。
	RecordLoginOnComplete(context.Context, string, time.Time) error
}

type Result struct {
	User     *domain.User
	Context  authn.Context
	Decision authn.Decision
}

type Module struct {
	authority  Authority
	challenges mfachallenge.Store
	auditor    *notify.Auditor
	issuer     *sessionissue.Issuer
	issuerURL  string
}

func New(authority Authority, challenges mfachallenge.Store) *Module {
	if authority == nil || challenges == nil {
		panic("authcompletion: authority and challenges are required")
	}
	return &Module{authority: authority, challenges: challenges}
}

// ForLogin constructs an immutable login completion module at startup. Evidence
// checks and self-service reuse share the same authority and challenge store.
func (m *Module) ForLogin(issuer *sessionissue.Issuer, issuerURL string, auditor *notify.Auditor) *Module {
	if issuer == nil {
		panic("authcompletion: login issuer is required")
	}
	next := *m
	next.issuer, next.issuerURL = issuer, issuerURL
	if auditor != nil {
		next.auditor = auditor
	}
	return &next
}

// WithAuditor returns a new module; callers configure it only during startup.
func (m *Module) WithAuditor(auditor *notify.Auditor) *Module {
	next := *m
	next.auditor = auditor
	return &next
}

func invalidEvidence() error {
	return response.NewAPIError(response.CodeUnauthorized, "authentication evidence is no longer valid; reauthenticate", nil)
}

func (m *Module) account(ctx context.Context, subject authn.Context, validateEvidence bool) (*domain.User, authn.AccountState, error) {
	if validateEvidence && subject.Validate() != nil {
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

// CheckFactorAllowed enforces the effective tenant + organization MFA policy
// before enrolling or registering an authenticator (TOTP or WebAuthn).
// Unreadable policy state fails closed (503); disallowed factor returns 400.
func (m *Module) CheckFactorAllowed(ctx context.Context, tenantID, userID, factor string) error {
	allowed, err := m.authority.AllowedFactors(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if !slices.Contains(allowed, factor) {
		return response.NewAPIError(response.CodeValidation,
			fmt.Sprintf("%s is not allowed by MFA policy", strings.ToUpper(factor)), nil)
	}
	return nil
}

// AuditLogin persists the durable login success Audit Event before credential
// delivery (F1 §1). Persistence failure fails closed (503) so credentials are
// never issued without a durable audit record.
func (m *Module) AuditLogin(ctx context.Context, subject authn.Context) error {
	auditor := m.auditor
	if auditor == nil {
		return nil
	}
	tenantID := subject.TenantID
	if tenantID == "" {
		tenantID, _ = domain.TenantIDFromContext(ctx)
	}
	if tenantID == "" {
		return response.NewAPIError(response.CodeTenantMissing, "tenant context required for audit", nil)
	}
	eventID, err := mq.NewID()
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "audit event ID unavailable", nil)
	}
	device := sso.DeviceFromContext(ctx)
	details := map[string]any{}
	if len(subject.Methods) > 0 {
		details["methods"] = append([]string(nil), subject.Methods...)
	}
	event := notify.AuditEvent{
		ID: eventID, TenantID: tenantID, ActorID: subject.UserID, Action: "login",
		Resource: subject.UserID, Outcome: "success",
		IP: device.IP, UserAgent: device.UserAgent, Details: details,
	}
	if err := auditor.Record(ctx, event); err != nil {
		slog.Warn("login audit persistence failed", "tenant", tenantID, "outcome", "success", "error", err)
		return response.NewAPIError(response.CodeStateUnavailable, "audit event could not be persisted", nil)
	}
	return nil
}

// Reuse re-checks previously established evidence against the current account
// and policy. It shares account validity, credential generation and the
// decision with Finish: SSO reuse cannot skip the generation check that a
// fresh login applies, so global sign-out invalidates reused sessions too.
func (m *Module) Reuse(ctx context.Context, subject authn.Context) (Result, error) {
	// The caller already resolved this subject from a trusted Login Session;
	// its evidence shape was validated when the session was established.
	user, state, err := m.account(ctx, subject, false)
	if err != nil {
		return Result{}, err
	}
	if err := (authn.Completion{}).AuthorizeOriginal(subject, state); err != nil {
		return Result{}, invalidEvidence()
	}
	decision, err := m.authority.Decide(ctx, subject, user.MFARequired)
	if err != nil {
		return Result{}, err
	}
	return Result{User: user, Context: subject, Decision: decision}, nil
}

// AuthorizeOriginal runs before consuming a factor or confirming enrollment.
func (m *Module) AuthorizeOriginal(ctx context.Context, subject authn.Context) error {
	_, state, err := m.account(ctx, subject, true)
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

type termsChecker interface {
	RequireTermsAccepted(ctx context.Context, tenantID, userID string) error
}

func (m *Module) finish(ctx context.Context, subject authn.Context, binding *authtxn.Binding, confirmed, unavailableFactor bool) (Result, error) {
	user, state, err := m.account(ctx, subject, true)
	if err != nil {
		return Result{}, err
	}
	// 所有认证入口（账密、MFA、Passkey、联邦）统一受生效条款约束，
	// 不能靠改走 Passkey 或外部 IdP 绕过租户强制条款。
	if tc, ok := m.authority.(termsChecker); ok {
		if err := tc.RequireTermsAccepted(ctx, user.TenantID, user.ID); err != nil {
			return Result{}, err
		}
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
		var allowed []string
		if decision.State == authn.StateNeedsEnrollment || decision.State == authn.StateNeedsRecovery {
			allowed, err = m.authority.AllowedFactors(ctx, user.TenantID, user.ID)
			if err != nil {
				return Result{}, err
			}
		}
		return Result{}, beginPending(ctx, m.challenges, subject, binding, decision, allowed...)
	}
	// 认证已判定完成：记录最近登录。auth_time 是本次证据的权威时刻，
	// 补充因子不改写它；写失败仅告警，不能撤销一次已成立的认证。
	if err := m.authority.RecordLoginOnComplete(ctx, user.ID, subject.AuthTime); err != nil {
		slog.Warn("record last login failed", "tenant", user.TenantID, "user", user.ID, "error", err)
	}
	return Result{User: user, Context: subject, Decision: decision}, nil
}
