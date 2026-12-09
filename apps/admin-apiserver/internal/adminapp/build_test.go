package adminapp

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type noopAuthClient struct{}

func (noopAuthClient) Authorize(context.Context, *authpb.AuthorizeRequest, ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{}, nil
}
func (noopAuthClient) SendEmailVerification(context.Context, *authpb.SendEmailVerificationRequest, ...grpc.CallOption) (*authpb.SendEmailVerificationResponse, error) {
	return &authpb.SendEmailVerificationResponse{}, nil
}
func (noopAuthClient) GetUserLockouts(context.Context, *authpb.GetUserLockoutsRequest, ...grpc.CallOption) (*authpb.GetUserLockoutsResponse, error) {
	return &authpb.GetUserLockoutsResponse{}, nil
}
func (noopAuthClient) RevokeUserTokens(context.Context, *authpb.RevokeUserTokensRequest, ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error) {
	return &authpb.RevokeUserTokensResponse{}, nil
}
func (noopAuthClient) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	return &authpb.ValidateTokenResponse{}, nil
}
func (noopAuthClient) ClearLockout(context.Context, *authpb.ClearLockoutRequest, ...grpc.CallOption) (*authpb.ClearLockoutResponse, error) {
	return &authpb.ClearLockoutResponse{}, nil
}

func TestBuildRejectsMissingDependencies(t *testing.T) {
	if _, err := Build(Infra{}); err == nil {
		t.Fatal("Build accepted a missing store")
	}
	if _, err := Build(Infra{Store: &db.Store{}}); err == nil {
		t.Fatal("Build accepted a missing auth client")
	}
	queue := mq.NewMemoryQueue(1)
	defer queue.Close()
	if _, err := Build(Infra{Store: &db.Store{}, AuthClient: &noopAuthClient{}, Queue: nil}); err == nil {
		t.Fatal("Build accepted a missing queue")
	}
}
