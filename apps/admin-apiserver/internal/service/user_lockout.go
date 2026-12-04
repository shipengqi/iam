package service

import (
	"context"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"time"
)

type UserLockoutReader interface {
	Read(context.Context, string, []string) (map[string]*time.Time, error)
}

func (s *UserService) SetLockoutReader(reader UserLockoutReader) { s.lockoutReader = reader }
func (s *UserService) LockoutStates(ctx context.Context, ids []string) (map[string]*time.Time, error) {
	if len(ids) == 0 {
		return map[string]*time.Time{}, nil
	}
	tenantID, err := db.ResolveTenant(ctx)
	if err != nil {
		return nil, err
	}
	if s.lockoutReader == nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "lockout state unavailable", nil)
	}
	states, err := s.lockoutReader.Read(ctx, tenantID, ids)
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
