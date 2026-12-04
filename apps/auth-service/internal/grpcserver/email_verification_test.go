package grpcserver

import (
	"context"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

type recordingVerification struct {
	tenant string
	calls  int
	err    error
}

func (r *recordingVerification) SendVerification(ctx context.Context, user, actor string) error {
	r.tenant, _ = domain.TenantIDFromContext(ctx)
	r.calls++
	return r.err
}

func TestVerificationRPCBindsTenantAndRequiresConfirmedDelivery(t *testing.T) {
	sender := &recordingVerification{}
	server := &Server{admission: tenantadmission.NewStubAdmission(), recovery: sender}
	request := &authpb.SendEmailVerificationRequest{TenantId: "t1", UserId: "u1", ActorId: "a1"}
	_, err := server.SendEmailVerification(domain.WithTenant(context.Background(), "other"), request)
	if status.Code(err) != codes.PermissionDenied || sender.calls != 0 {
		t.Fatalf("conflicting tenant must not deliver: %v", err)
	}
	result, err := server.SendEmailVerification(context.Background(), request)
	if err != nil || !result.GetQueued() || sender.tenant != "t1" {
		t.Fatalf("tenant not bound or queueing not confirmed: %+v %v", result, err)
	}
	sender.err = response.NewAPIError(response.CodeStateUnavailable, "backend-secret", nil)
	_, err = server.SendEmailVerification(context.Background(), request)
	if status.Code(err) != codes.Unavailable || status.Convert(err).Message() == "backend-secret" {
		t.Fatalf("delivery failure must be sanitized and unavailable: %v", err)
	}
}
