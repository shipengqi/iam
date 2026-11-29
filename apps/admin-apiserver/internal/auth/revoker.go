package auth

import (
	"context"
	"fmt"

	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// TokenRevokerClient 是 authpb.AuthServiceClient 中与撤销相关的最小接口。
type TokenRevokerClient interface {
	RevokeUserTokens(ctx context.Context, in *authpb.RevokeUserTokensRequest, opts ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error)
}

// TokenRevoker 是纯传输适配器：失败一律上抛，nil client 不再伪成功。
// 新的业务装配走 internal/credentialrevocation.GRPCSink + platform 深模块；
// 本类型保留仅为既有调用方提供 fail-closed 的 gRPC 传输语义。
type TokenRevoker struct {
	client TokenRevokerClient
}

func NewTokenRevoker(client TokenRevokerClient) *TokenRevoker {
	return &TokenRevoker{client: client}
}

func (r *TokenRevoker) RevokeUserTokens(ctx context.Context, tenantID, userID string) error {
	if r == nil || r.client == nil || tenantID == "" || userID == "" {
		return platformcred.ErrUnavailable
	}
	resp, err := r.client.RevokeUserTokens(ctx, &authpb.RevokeUserTokensRequest{
		TenantId: tenantID, UserId: userID,
	})
	if err != nil {
		return err
	}
	if resp == nil || !resp.GetRevoked() {
		return fmt.Errorf("grpc revoke: not confirmed: %w", platformcred.ErrUnavailable)
	}
	return nil
}
