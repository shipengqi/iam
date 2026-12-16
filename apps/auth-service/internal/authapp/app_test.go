package authapp

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// Shutdown 必须能安全地用于 Build 中途失败、部分字段为空的应用。
func TestShutdownToleratesPartiallyBuiltApp(t *testing.T) {
	app := &App{logger: discardLogger()}
	if err := app.Shutdown(); err != nil {
		t.Fatalf("Shutdown on empty App: %v", err)
	}
}

// AUTH-35 的剩余缺口：服务器与健康检查都有 nil 守卫，但 logger 没有。
// Build 在装配 logger 之前失败时，Shutdown 会在收尾日志上 panic。
func TestShutdownToleratesAppWithoutLogger(t *testing.T) {
	app := &App{}
	if err := app.Shutdown(); err != nil {
		t.Fatalf("Shutdown on App without logger: %v", err)
	}
}

// 关闭时必须在停止 gRPC 之前把空服务名和业务服务名都置为 NOT_SERVING：
// 只改 "" 会让按 "iam.auth.v1.AuthService" 探活的管理面继续看到 SERVING。
func TestShutdownMarksBothHealthServicesNotServing(t *testing.T) {
	grpcSrv := grpc.NewServer()
	healthSrv := health.NewServer()
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthSrv.SetServingStatus(authServiceGRPCName, healthpb.HealthCheckResponse_SERVING)

	app := &App{logger: discardLogger(), grpcSrv: grpcSrv, health: healthSrv}
	if err := app.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	for _, service := range []string{"", authServiceGRPCName} {
		resp, err := healthSrv.Check(context.Background(), &healthpb.HealthCheckRequest{Service: service})
		if err != nil {
			t.Fatalf("health check %q: %v", service, err)
		}
		if got := resp.GetStatus(); got != healthpb.HealthCheckResponse_NOT_SERVING {
			t.Fatalf("health status %q = %v, want NOT_SERVING", service, got)
		}
	}
}

// GracefulStop 会被未结束的长连接拖住；Shutdown 必须在超时后回退到 Stop，
// 否则进程要等 SIGKILL，Close 里的后台 worker 收尾永远不会执行。
func TestShutdownFallsBackToStopWhenDrainBlocks(t *testing.T) {
	previous := shutdownTimeout
	shutdownTimeout = 200 * time.Millisecond
	t.Cleanup(func() { shutdownTimeout = previous })

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcSrv := grpc.NewServer()
	healthSrv := health.NewServer()
	healthpb.RegisterHealthServer(grpcSrv, healthSrv)
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthSrv.SetServingStatus(authServiceGRPCName, healthpb.HealthCheckResponse_SERVING)
	go func() { _ = grpcSrv.Serve(listener) }()

	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := healthpb.NewHealthClient(conn).Watch(ctx, &healthpb.HealthCheckRequest{Service: ""})
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("watch first message: %v", err)
	}

	app := &App{logger: discardLogger(), grpcSrv: grpcSrv, health: healthSrv}
	start := time.Now()
	err = app.Shutdown()
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("Shutdown returned nil; expected graceful stop timeout")
	}
	if !strings.Contains(err.Error(), "grpc graceful stop") {
		t.Fatalf("Shutdown error = %v, want grpc graceful stop timeout", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Shutdown took %v; forced stop did not bound the drain", elapsed)
	}
}

func TestReadyReflectsBuildAndShutdown(t *testing.T) {
	app := &App{logger: discardLogger()}
	if app.Ready() {
		t.Fatal("zero-value App must not report ready")
	}
	app.ready.Store(true)
	if !app.Ready() {
		t.Fatal("App with ready flag must report ready")
	}
	if err := app.Shutdown(); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if app.Ready() {
		t.Fatal("Shutdown must mark App not ready")
	}
	var nilApp *App
	if nilApp.Ready() {
		t.Fatal("nil App must not report ready")
	}
}
