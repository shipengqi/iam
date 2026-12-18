// Package credentialgate owns the combined decision about whether an
// authentication context may still be used. Credential generation, registered
// client policy and immediate revocation are one invariant; callers must not
// assemble those answers themselves or treat a missing dependency as "allowed".
package credentialgate

import (
	"context"
	"errors"
	"fmt"

	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
)

var (
	// ErrDenied means the context is no longer usable (401 business result).
	ErrDenied = errors.New("credential gate: authentication context denied")
	// ErrAccountDisabled means the account itself is suspended/disabled (wraps ErrDenied).
	ErrAccountDisabled = errors.New("credential gate: account disabled")
	// ErrStateUnavailable means the authoritative state could not be confirmed
	// and callers must fail closed with 503.
	ErrStateUnavailable = errors.New("credential gate: authoritative state unavailable")
	// ErrClientNotFound mirrors the OIDC client reader's business result.
	ErrClientNotFound = errors.New("credential gate: client not registered")
)

// Operation names the decision a caller needs. The operation is part of the
// interface because the same facts may be treated differently at sign time,
// verify time and refresh-recovery time.
type Operation string

const (
	OperationIssue      Operation = "issue"
	OperationVerify     Operation = "verify"
	OperationRefresh    Operation = "refresh"
	OperationRevalidate Operation = "revalidate"
)

// Facts is the complete authentication context the gate is allowed to decide
// on. Audience and Grant are policy inputs, never token-supplied authority.
type Facts struct {
	TenantID          string
	UserID            string
	ClientID          string
	SessionID         string
	FamilyID          string
	JTI               string
	Scope             string
	Audience          string
	Grant             string
	CredentialVersion int64
	IssuedAt          int64
	// ActorType 为空或 "user" 走用户凭据代际检查；"service" 是机器主体，
	// 无用户代际与同意记录，但仍走 client 策略、租户准入与撤销检查。
	ActorType string
}

const (
	ActorUser    = "user"
	ActorService = "service"
)

// Claims is the revocation-reader view of Facts. It deliberately contains only
// explicit revocation scopes; generation is solely the checker's concern.
type Claims struct {
	TenantID  string
	Subject   string
	SessionID string
	FamilyID  string
	JTI       string
	IssuedAt  int64
}

// Checker confirms the original authentication generation.
type Checker interface {
	Check(ctx context.Context, tenantID, userID string, version int64) error
}

// Client is the registered client policy subset. Check covers eligibility,
// grant, scope and audience in one decision.
type Client interface {
	Check(grant, scope, resource string) error
}

// ClientReader loads the current client policy; token claims never supply it.
type ClientReader interface {
	GetByClientID(ctx context.Context, tenantID, clientID string) (Client, error)
}

// Revocations reads immediate revocation markers.
type Revocations interface {
	IsRevoked(ctx context.Context, claims Claims) (bool, error)
}

// GrantChecker reports whether the tenant requires OAuth consent and, if so,
// whether an active grant covers the requested scopes. Reading failures must
// be returned as errors so the gate fails closed.
type GrantChecker interface {
	Check(ctx context.Context, tenantID, userID, clientID, scope string) (required, satisfied bool, err error)
}

// Gate is the only seam callers cross for "may this context continue?".
type Gate interface {
	Check(ctx context.Context, op Operation, facts Facts) error
	// HasClientPolicy reports whether a current client policy reader is
	// configured. Callers use it to fail closed instead of skipping checks.
	HasClientPolicy() bool
}

// Guard is the deep implementation behind Gate. It owns the combination
// invariant and the single error mapping for all operations.
type Guard struct {
	checker            Checker
	clients            ClientReader
	revocations        Revocations
	audience           string
	strict             bool
	requireRevocations bool
	grants             GrantChecker
}

// New constructs the production gate. Every dependency is required: a nil
// dependency is an assembly error, never a reason to weaken the decision.
func New(checker Checker, clients ClientReader, revocations Revocations, audience string) *Guard {
	if checker == nil || clients == nil || revocations == nil {
		panic("credentialgate: checker, client policy and revocations are required")
	}
	return &Guard{checker: checker, clients: clients, revocations: revocations, audience: audience, strict: true}
}

// NewWithGrants is the production constructor when OAuth consent is in force.
// Consent is checked on verification/refresh/revalidation only: issuance happens
// before the user grants consent in the authorization flow.
func NewWithGrants(checker Checker, clients ClientReader, revocations Revocations, audience string, grants GrantChecker) *Guard {
	g := New(checker, clients, revocations, audience)
	if grants == nil {
		panic("credentialgate: grant checker required")
	}
	g.grants = grants
	return g
}

// NewTest constructs an explicit deterministic adapter for isolated module
// tests. Missing dependencies are simply not applicable to that test; the
// adapter is never used by production assembly.
func NewTest(checker Checker, clients ClientReader, revocations Revocations, audience string) *Guard {
	return &Guard{checker: checker, clients: clients, revocations: revocations, audience: audience}
}

// NewTestWithRevocationRequired is an explicit adapter for modules whose
// contract requires a revocation reader even when generation checks are
// intentionally absent.
func NewTestWithRevocationRequired(checker Checker, clients ClientReader, revocations Revocations, audience string) *Guard {
	g := NewTest(checker, clients, revocations, audience)
	g.requireRevocations = true
	return g
}

// Allow is an explicit no-policy adapter for cryptographic-only tests. It is
// intentionally obvious at the injection site: nothing can silently downgrade
// to it.
var Allow Gate = NewTest(nil, nil, nil, "")

func (g *Guard) HasClientPolicy() bool { return g != nil && g.clients != nil }

func (g *Guard) Check(ctx context.Context, op Operation, facts Facts) error {
	if g == nil {
		return ErrStateUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// A production gate cannot answer without all three authoritative inputs.
	// Client policy is only consulted when the context carries a client id
	// (ID-token verification does not).
	if g.strict && (g.checker == nil || g.revocations == nil || (facts.ClientID != "" && g.clients == nil)) {
		return ErrStateUnavailable
	}
	if g.requireRevocations && g.revocations == nil {
		return ErrStateUnavailable
	}
	// 机器主体没有用户凭据代际，跳过 checker；client 策略与撤销检查仍在下方执行。
	if g.checker != nil && facts.ActorType != ActorService {
		if err := g.checker.Check(ctx, facts.TenantID, facts.UserID, facts.CredentialVersion); err != nil {
			switch {
			case errors.Is(err, credentialstate.ErrAccountDisabled):
				return fmt.Errorf("%w: %w", ErrAccountDisabled, ErrDenied)
			case errors.Is(err, credentialstate.ErrInvalid),
				errors.Is(err, credentialstate.ErrAccountNotFound),
				errors.Is(err, ErrDenied):
				return ErrDenied
			default:
				return ErrStateUnavailable
			}
		}
	}
	if g.clients != nil && facts.ClientID != "" {
		client, err := g.clients.GetByClientID(ctx, facts.TenantID, facts.ClientID)
		if err != nil {
			if errors.Is(err, ErrClientNotFound) {
				return ErrDenied
			}
			return ErrStateUnavailable
		}
		if client == nil {
			return ErrDenied
		}
		grant, resource := facts.Grant, facts.Audience
		if grant == "" {
			grant = "authorization_code"
		}
		if resource == "" {
			resource = g.audience
		}
		if err := client.Check(grant, facts.Scope, resource); err != nil {
			return ErrDenied
		}
	}
	if g.grants != nil && op != OperationIssue && facts.ClientID != "" && facts.UserID != "" && facts.ActorType != ActorService {
		required, satisfied, err := g.grants.Check(ctx, facts.TenantID, facts.UserID, facts.ClientID, facts.Scope)
		if err != nil {
			return ErrStateUnavailable
		}
		if required && !satisfied {
			return ErrDenied
		}
	}
	if g.revocations != nil {
		revoked, err := g.revocations.IsRevoked(ctx, Claims{
			TenantID: facts.TenantID, Subject: facts.UserID,
			SessionID: facts.SessionID, FamilyID: facts.FamilyID,
			JTI: facts.JTI, IssuedAt: facts.IssuedAt,
		})
		if err != nil {
			return ErrStateUnavailable
		}
		if revoked {
			return ErrDenied
		}
	}
	_ = op // the operation is part of the interface; all operations share the invariant
	return nil
}
