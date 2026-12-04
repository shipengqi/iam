package emailverification

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"testing"
)

type fakeClient struct {
	result *authpb.SendEmailVerificationResponse
	err    error
}

func (f fakeClient) SendEmailVerification(context.Context, *authpb.SendEmailVerificationRequest, ...grpc.CallOption) (*authpb.SendEmailVerificationResponse, error) {
	return f.result, f.err
}
func TestOnlyConfirmedQueueingIsSuccess(t *testing.T) {
	for _, tc := range []struct {
		client Client
		status int
	}{
		{nil, 503}, {fakeClient{}, 503}, {fakeClient{result: &authpb.SendEmailVerificationResponse{}}, 503},
		{fakeClient{err: status.Error(codes.Unavailable, "backend-secret")}, 503},
		{fakeClient{err: status.Error(codes.PermissionDenied, "denied")}, 403},
		{fakeClient{result: &authpb.SendEmailVerificationResponse{Queued: true}}, 200},
	} {
		err := New(tc.client).Send(context.Background(), "t1", "u1", "a1")
		if tc.status == 200 {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.HTTPStatus != tc.status {
			t.Fatalf("want %d, got %v", tc.status, err)
		}
	}
}
