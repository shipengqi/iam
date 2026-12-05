package oidc

import (
	"context"
	"errors"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// gateClients adapts the OIDC client reader to the gate's narrow client port.
// It keeps the gate independent of OIDC protocol types while preserving the
// business/unavailable distinction of the existing reader.
type gateClients struct{ reader ClientReader }

func (r gateClients) GetByClientID(ctx context.Context, tenantID, clientID string) (credentialgate.Client, error) {
	if r.reader == nil {
		return nil, credentialgate.ErrClientNotFound
	}
	client, err := r.reader.GetByClientID(ctx, tenantID, clientID)
	if err != nil {
		if errors.Is(err, ErrClientNotFound) {
			return nil, credentialgate.ErrClientNotFound
		}
		return nil, err
	}
	if client == nil {
		return nil, credentialgate.ErrClientNotFound
	}
	return client, nil
}

// gateRevocations adapts the revocation reader's claims shape.
type gateRevocations struct{ store revocationReader }

func (r gateRevocations) IsRevoked(ctx context.Context, claims credentialgate.Claims) (bool, error) {
	if r.store == nil {
		return false, errors.New("oidc: revocation store not configured")
	}
	return r.store.IsRevoked(ctx, TokenClaims{
		Subject: claims.Subject, TenantID: claims.TenantID,
		SessionID: claims.SessionID, FamilyID: claims.FamilyID,
		JTI: claims.JTI, IssuedAt: claims.IssuedAt,
	})
}

// NewGate is the production adapter. All authoritative inputs are required;
// the returned gate is the only place that decides whether an authentication
// context may be used for signing, verification or refresh rotation.
func NewGate(checker credentialstate.Checker, clients ClientReader, revocations revocationReader, audience string) credentialgate.Gate {
	return credentialgate.New(checker, asGateClients(clients), asGateRevocations(revocations), audience)
}

// NewGateWithGrants is the production adapter when OAuth consent is enforced.
func NewGateWithGrants(checker credentialstate.Checker, clients ClientReader, revocations revocationReader, audience string, grants credentialgate.GrantChecker) credentialgate.Gate {
	return credentialgate.NewWithGrants(checker, asGateClients(clients), asGateRevocations(revocations), audience, grants)
}

// NewTestGate is an explicit deterministic adapter for isolated module tests.
// It is never used by the production composition root.
func NewTestGate(checker credentialstate.Checker, clients ClientReader, revocations revocationReader, audience string) credentialgate.Gate {
	return credentialgate.NewTest(checker, asGateClients(clients), asGateRevocations(revocations), audience)
}

// NewTestGateWithRevocationRequired keeps the legacy store contract's
// fail-closed revocation reader while routing the decision through the gate.
func NewTestGateWithRevocationRequired(revocations revocationReader) credentialgate.Gate {
	return credentialgate.NewTestWithRevocationRequired(nil, nil, asGateRevocations(revocations), "")
}

func asGateClients(reader ClientReader) credentialgate.ClientReader {
	if reader == nil {
		return nil
	}
	return gateClients{reader}
}

func asGateRevocations(store revocationReader) credentialgate.Revocations {
	if store == nil {
		return nil
	}
	return gateRevocations{store}
}

// gateError maps the gate's two error modes onto local protocol results.
func gateError(err error, unavailable, denied error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, credentialgate.ErrDenied):
		return denied
	default:
		return unavailable
	}
}

// refreshGateError keeps the refresh path's 401/503 mapping in the adapter
// layer rather than spreading gate sentinel checks across rotation and commit.
func refreshGateError(err error) error {
	return gateError(err,
		response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil),
		ErrRefreshInvalid)
}
