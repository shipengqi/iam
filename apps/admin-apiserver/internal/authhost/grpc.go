// Package authhost adapts authoritative account security operations to auth-service gRPC.
package authhost

import (
	"context"
	"fmt"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Client is the remote surface used by the membership and shared account modules.
type Client interface {
	GetUserLockouts(context.Context, *authpb.GetUserLockoutsRequest, ...grpc.CallOption) (*authpb.GetUserLockoutsResponse, error)
	ClearLockout(context.Context, *authpb.ClearLockoutRequest, ...grpc.CallOption) (*authpb.ClearLockoutResponse, error)
	SendEmailVerification(context.Context, *authpb.SendEmailVerificationRequest, ...grpc.CallOption) (*authpb.SendEmailVerificationResponse, error)
}

type Adapter struct{ client Client }

func New(client Client) *Adapter { return &Adapter{client: client} }

func (r *Adapter) Read(ctx context.Context, tenantID string, ids []string) (map[string]*time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	unavailable := func() (map[string]*time.Time, error) {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "lockout state unavailable", nil)
	}
	if r.client == nil {
		return unavailable()
	}
	resp, err := r.client.GetUserLockouts(ctx, &authpb.GetUserLockoutsRequest{TenantId: tenantID, UserIds: ids})
	if err != nil || resp == nil {
		return unavailable()
	}
	out := make(map[string]*time.Time, len(ids))
	for _, id := range ids {
		state, ok := resp.States[id]
		if !ok || state == nil {
			return unavailable()
		}
		out[id] = nil
		if state.LockedUntilUnix > 0 {
			until := time.Unix(state.LockedUntilUnix, 0).UTC()
			out[id] = &until
		}
	}
	return out, nil
}

// Clear 要求对端明确确认 Cleared=true；nil 客户端、gRPC 错误、伪成功一律失败，
// 避免管理员看到「解锁成功」而用户实际仍被锁。
func (c *Adapter) Clear(ctx context.Context, tenantID, userID string) error {
	if c == nil || c.client == nil {
		return fmt.Errorf("grpc clear lockout: client unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := c.client.ClearLockout(ctx, &authpb.ClearLockoutRequest{
		TenantId: tenantID, UserId: userID,
	})
	if err != nil {
		return fmt.Errorf("grpc clear lockout: %w", err)
	}
	if resp == nil || !resp.GetCleared() {
		return fmt.Errorf("grpc clear lockout: not confirmed")
	}
	return nil
}

func (r *Adapter) Send(ctx context.Context, tenantID, userID, actorID string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	unavailable := func() error {
		return response.NewAPIError(response.CodeStateUnavailable, "email verification unavailable", nil)
	}
	if r.client == nil {
		return unavailable()
	}
	result, err := r.client.SendEmailVerification(ctx, &authpb.SendEmailVerificationRequest{TenantId: tenantID, UserId: userID, ActorId: actorID})
	if err != nil {
		switch status.Code(err) {
		case codes.InvalidArgument:
			return response.NewAPIError(response.CodeValidation, "account has no available email verification channel", nil)
		case codes.PermissionDenied:
			return response.NewAPIError(response.CodeForbidden, "email verification denied", nil)
		case codes.NotFound:
			return response.NewAPIError(response.CodeNotFound, "user not found", nil)
		case codes.FailedPrecondition:
			return response.NewAPIError(response.CodeConflict, "email is already verified; reload the account", nil)
		default:
			return unavailable()
		}
	}
	if result == nil || !result.GetQueued() {
		return unavailable()
	}
	return nil
}
