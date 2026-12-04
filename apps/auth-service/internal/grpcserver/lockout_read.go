package grpcserver

import (
	"context"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/packages/go/platform/db"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"strings"
)

type LockoutReader interface {
	Check(context.Context, string) (lockout.Status, error)
}

func (s *Server) GetUserLockouts(ctx context.Context, req *authpb.GetUserLockoutsRequest) (*authpb.GetUserLockoutsResponse, error) {
	tenantID := strings.TrimSpace(req.GetTenantId())
	if tenantID == "" || len(req.GetUserIds()) > 200 {
		return nil, status.Error(codes.InvalidArgument, "tenant and at most 200 users are required")
	}
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "tenant context mismatch")
	}
	if _, err := s.admission.Admit(bound, tenantID); err != nil {
		return nil, status.Error(codes.Unavailable, "tenant admission unavailable")
	}
	reader, ok := s.lockouts.(LockoutReader)
	if !ok || s.lockoutUsers == nil {
		return nil, status.Error(codes.Unavailable, "lockout read unavailable")
	}
	states := make(map[string]*authpb.UserLockout, len(req.GetUserIds()))
	for _, id := range req.GetUserIds() {
		if id == "" {
			return nil, status.Error(codes.InvalidArgument, "user id is required")
		}
		if _, done := states[id]; done {
			continue
		}
		keys, err := s.userLockoutKeys(bound, tenantID, id)
		if err != nil {
			return nil, err
		}
		state := &authpb.UserLockout{}
		for _, key := range keys {
			value, err := reader.Check(bound, key)
			if err != nil {
				return nil, status.Error(codes.Unavailable, "lockout read failed")
			}
			if value.Locked && value.LockedUntil != nil && value.LockedUntil.Unix() > state.LockedUntilUnix {
				state.LockedUntilUnix = value.LockedUntil.Unix()
			}
		}
		states[id] = state
	}
	return &authpb.GetUserLockoutsResponse{States: states}, nil
}

func (s *Server) userLockoutKeys(ctx context.Context, tenantID, id string) ([]string, error) {
	u, err := s.lockoutUsers.GetByID(ctx, id)
	if err != nil || u == nil || u.TenantID != tenantID {
		return nil, status.Error(codes.Unavailable, "lockout account unavailable")
	}
	keys := []string{lockout.UserKey(tenantID, id)}
	for _, identifier := range []string{u.Phone, u.Email, u.Username} {
		if identifier != "" {
			keys = append(keys, lockout.IdentifierKey(tenantID, identifier))
		}
	}
	return keys, nil
}
