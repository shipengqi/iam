package auth

import (
	"context"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// TokenRevokerClient 是 authpb.AuthServiceClient 中与撤销相关的最小接口。
type TokenRevokerClient interface {
	RevokeUserTokens(ctx context.Context, in *authpb.RevokeUserTokensRequest, opts ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error)
}

// TokenRevoker 把 gRPC 调用适配为 service.TokenRevoker。
type TokenRevoker struct {
	client TokenRevokerClient
}

func NewTokenRevoker(client TokenRevokerClient) *TokenRevoker {
	return &TokenRevoker{client: client}
}

func (r *TokenRevoker) RevokeUserTokens(ctx context.Context, tenantID, userID string) error {
	if r == nil || r.client == nil || tenantID == "" || userID == "" {
		return nil
	}
	_, err := r.client.RevokeUserTokens(ctx, &authpb.RevokeUserTokensRequest{
		TenantId: tenantID, UserId: userID,
	})
	return err
}
