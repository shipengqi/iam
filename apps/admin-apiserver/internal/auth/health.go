package auth

import (
	"context"
	"errors"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health/grpc_health_v1"
)

// CheckHealth 查询 auth-service 的标准 gRPC health 服务，仅 SERVING 视为可用。
func CheckHealth(ctx context.Context, conn grpc.ClientConnInterface, service string) error {
	if conn == nil {
		return errors.New("auth: nil grpc connection")
	}
	resp, err := grpc_health_v1.NewHealthClient(conn).Check(ctx, &grpc_health_v1.HealthCheckRequest{Service: service})
	if err != nil {
		return err
	}
	if resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		return errors.New("auth-service is not serving")
	}
	return nil
}
