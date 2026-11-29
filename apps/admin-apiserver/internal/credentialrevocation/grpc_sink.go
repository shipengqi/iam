// Package credentialrevocation 提供 admin-apiserver 的跨服务撤销投递 adapter。
// 管理面不直接读 auth-service 的表，只经 gRPC RevokeUserTokens 声明用户作废。
package credentialrevocation

import (
	"context"
	"fmt"
	"time"

	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// tokenRevokerClient 是 authpb.AuthServiceClient 中与撤销相关的最小接口。
type tokenRevokerClient interface {
	RevokeUserTokens(ctx context.Context, in *authpb.RevokeUserTokensRequest,
		opts ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error)
}

// GRPCSink 把平台深模块的撤销动作投递到 auth-service。
type GRPCSink struct {
	client tokenRevokerClient
}

// NewGRPCSink 构造 adapter。
func NewGRPCSink(client tokenRevokerClient) *GRPCSink { return &GRPCSink{client: client} }

// RevokeUser 是关键步骤：nil 客户端、gRPC 错误、Revoked:false 伪成功一律失败。
func (s *GRPCSink) RevokeUser(ctx context.Context, scope platformcred.Scope, _ time.Duration) error {
	if s == nil || s.client == nil {
		return platformcred.ErrUnavailable
	}
	resp, err := s.client.RevokeUserTokens(ctx, &authpb.RevokeUserTokensRequest{
		TenantId: scope.TenantID, UserId: scope.UserID,
	})
	if err != nil {
		return fmt.Errorf("grpc revoke: %w", err)
	}
	if resp == nil || !resp.GetRevoked() {
		return fmt.Errorf("grpc revoke: not confirmed: %w", platformcred.ErrUnavailable)
	}
	return nil
}

// DeleteUserSessions 在 admin 侧是 no-op：对端 user 级标记已覆盖所有会话。
func (s *GRPCSink) DeleteUserSessions(context.Context, platformcred.Scope) error { return nil }

// RevokeSession 在 admin 侧是 no-op（对端 user 标记已覆盖）。
func (s *GRPCSink) RevokeSession(context.Context, platformcred.Scope, time.Duration) error {
	return nil
}

// RevokeJTI 在 admin 侧是 no-op（对端 user 标记已覆盖）。
func (s *GRPCSink) RevokeJTI(context.Context, platformcred.Scope, time.Duration) error {
	return nil
}

var _ platformcred.Sink = (*GRPCSink)(nil)
