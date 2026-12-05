package consent

import (
	"context"
	"errors"
)

// PolicyReader reports whether a tenant requires explicit OAuth consent.
// The adapter lives in the composition root, keeping this module independent
// of the tenant-admission package.
type PolicyReader func(ctx context.Context, tenantID string) (bool, error)

// GateChecker adapts the grant model to the credential gate's seam.
type GateChecker struct {
	Service       *Service
	RequiresGrant PolicyReader
}

// Check implements credentialgate.GrantChecker. Any read failure fails closed.
func (c *GateChecker) Check(ctx context.Context, tenantID, userID, clientID, scope string) (bool, bool, error) {
	if c == nil || c.Service == nil || c.RequiresGrant == nil {
		return true, false, errors.New("consent: checker not configured")
	}
	required, err := c.RequiresGrant(ctx, tenantID)
	if err != nil {
		return true, false, err
	}
	if !required {
		return false, true, nil
	}
	grant, err := c.Service.Active(ctx, tenantID, userID, clientID)
	if errors.Is(err, ErrNoGrant) {
		return true, false, nil
	}
	if err != nil {
		return true, false, err
	}
	return true, Satisfied(grant, scope), nil
}
