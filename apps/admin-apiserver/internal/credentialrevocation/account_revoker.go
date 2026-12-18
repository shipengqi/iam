// Package credentialrevocation 提供 admin-apiserver 的跨服务撤销投递 adapter。
// 管理面不直接读 auth-service 的表，只经 gRPC RevokeUserTokens 声明账号级全局下线。
package credentialrevocation

import (
	"context"
	"errors"
	"fmt"
	"time"

	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// ErrUnsupportedTarget reports that a caller requested a non-account revocation
// target (session / family / token) over the remote admin gRPC boundary, which
// currently only provides account-level global sign-out.
var ErrUnsupportedTarget = errors.New("credential revocation: remote admin revoker only supports account target")

// tokenRevokerClient 是 authpb.AuthServiceClient 中与撤销相关的最小接口。
type tokenRevokerClient interface {
	RevokeUserTokens(ctx context.Context, in *authpb.RevokeUserTokensRequest,
		opts ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error)
}

// AccountRevoker 直接满足 platformcred.SubjectRevocation：只受理 TargetAccount
// 并经 gRPC 委托给 auth-service 唯一的权威撤销模块；未支持目标 fail-closed 拒绝，
// 绝不以空操作伪装成功（ADR-0005 / ADR-0006）。
type AccountRevoker struct {
	client tokenRevokerClient
}

// NewAccountRevoker 构造跨进程账号撤销 adapter。
func NewAccountRevoker(client tokenRevokerClient) *AccountRevoker {
	return &AccountRevoker{client: client}
}

// Revoke 执行账号级全局下线。非 TargetAccount 目标、缺失租户/用户、nil 客户端、
// gRPC 错误或 Revoked:false 伪成功一律返回精确 503 STATE_UNAVAILABLE。
func (r *AccountRevoker) Revoke(ctx context.Context, scope platformcred.Scope) error {
	if scope.Target != platformcred.TargetAccount {
		return platformcred.UnavailableError(scope, "validate", ErrUnsupportedTarget)
	}
	if scope.TenantID == "" || scope.UserID == "" {
		return platformcred.UnavailableError(scope, "validate", platformcred.ErrInvalidScope)
	}
	if r == nil || r.client == nil {
		return platformcred.UnavailableError(scope, platformcred.StepRevokeUser, platformcred.ErrUnavailable)
	}
	callCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := r.client.RevokeUserTokens(callCtx, &authpb.RevokeUserTokensRequest{
		TenantId: scope.TenantID, UserId: scope.UserID,
	})
	if err != nil {
		return platformcred.UnavailableError(scope, platformcred.StepRevokeUser, fmt.Errorf("grpc revoke: %w", err))
	}
	if resp == nil || !resp.GetRevoked() {
		return platformcred.UnavailableError(scope, platformcred.StepRevokeUser,
			fmt.Errorf("grpc revoke: not confirmed: %w", platformcred.ErrUnavailable))
	}
	return nil
}

var _ platformcred.SubjectRevocation = (*AccountRevoker)(nil)
