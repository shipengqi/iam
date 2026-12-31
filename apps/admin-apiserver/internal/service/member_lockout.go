package service

import (
	"context"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type MemberLockoutReader interface {
	Read(context.Context, string, []string) (map[string]*time.Time, error)
}

func (r *memberRead) lockoutStates(ctx context.Context, ids []string) (map[string]*time.Time, error) {
	if len(ids) == 0 {
		return map[string]*time.Time{}, nil
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	states, err := r.lockouts.Read(ctx, tenantID, ids)
	if err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "lockout state unavailable", nil)
	}
	for _, id := range ids {
		if _, ok := states[id]; !ok {
			return nil, response.NewAPIError(response.CodeStateUnavailable, "lockout state unavailable", nil)
		}
	}
	return states, nil
}
