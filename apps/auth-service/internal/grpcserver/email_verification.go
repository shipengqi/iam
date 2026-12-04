package grpcserver

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"strings"
)

type EmailVerificationSender interface {
	SendVerification(context.Context, string, string) error
}

func (s *Server) SendEmailVerification(ctx context.Context, req *authpb.SendEmailVerificationRequest) (*authpb.SendEmailVerificationResponse, error) {
	tenantID, userID, actorID := strings.TrimSpace(req.GetTenantId()), strings.TrimSpace(req.GetUserId()), strings.TrimSpace(req.GetActorId())
	if tenantID == "" || userID == "" || actorID == "" {
		return nil, status.Error(codes.InvalidArgument, "tenant, user and actor are required")
	}
	bound, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, "tenant context mismatch")
	}
	if s.recovery == nil {
		return nil, status.Error(codes.Unavailable, "email verification unavailable")
	}
	if err := s.recovery.SendVerification(bound, userID, actorID); err != nil {
		var apiErr *response.APIError
		code := codes.Unavailable
		if errors.As(err, &apiErr) {
			switch apiErr.HTTPStatus {
			case 400:
				code = codes.InvalidArgument
			case 403:
				code = codes.PermissionDenied
			case 404:
				code = codes.NotFound
			case 409:
				code = codes.FailedPrecondition
			}
		}
		return nil, status.Error(code, "email verification request failed")
	}
	return &authpb.SendEmailVerificationResponse{Queued: true}, nil
}
