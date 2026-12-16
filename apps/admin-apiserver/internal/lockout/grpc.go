// Package lockout 提供 admin-apiserver 的跨服务解锁 adapter。
// 管理面不直接访问 auth-service 的 Redis，只经 gRPC ClearLockout 声明解锁。
package lockout

import (
	"context"
	"fmt"
	"time"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type clearClient interface {
	ClearLockout(ctx context.Context, in *authpb.ClearLockoutRequest,
		opts ...grpc.CallOption) (*authpb.ClearLockoutResponse, error)
}

// GRPCClearer 把解锁投递到 auth-service。
type GRPCClearer struct{ client clearClient }

func NewGRPCClearer(c clearClient) *GRPCClearer { return &GRPCClearer{client: c} }

// Clear 要求对端明确确认 Cleared=true；nil 客户端、gRPC 错误、伪成功一律失败，
// 避免管理员看到「解锁成功」而用户实际仍被锁。
func (c *GRPCClearer) Clear(ctx context.Context, tenantID, userID string) error {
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
