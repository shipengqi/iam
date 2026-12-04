package emailverification

import (
	"context"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"time"
)

type Client interface {
	SendEmailVerification(context.Context, *authpb.SendEmailVerificationRequest, ...grpc.CallOption) (*authpb.SendEmailVerificationResponse, error)
}
type Requester struct{ client Client }

func New(client Client) *Requester { return &Requester{client: client} }
func (r *Requester) Send(ctx context.Context, tenantID, userID, actorID string) error {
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
