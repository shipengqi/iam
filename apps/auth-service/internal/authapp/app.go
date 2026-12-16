package authapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

// authServiceGRPCName 是管理面健康检查探测的 gRPC 服务名。启动和关闭时都必须
// 与空服务名一起登记，否则按服务名探活的客户端只会拿到 UNKNOWN/NOT_FOUND。
var authServiceGRPCName = authpb.AuthService_ServiceDesc.ServiceName

// shutdownTimeout 是 HTTP 排空与 gRPC 优雅停止共用的上限。
var shutdownTimeout = 10 * time.Second

// App is the runnable auth-service: both servers, their background workers and
// the shutdown path. Callers do not need to know how the graph was wired.
type App struct {
	logger   *slog.Logger
	version  string
	addr     string
	grpcAddr string

	httpSrv      *http.Server
	grpcSrv      *grpc.Server
	grpcListener net.Listener
	health       *health.Server
	ready        atomic.Bool
	closers      []func()
}

// Ready 报告实例是否已完成装配/预热并可接收流量。关闭开始时置为 false。
func (a *App) Ready() bool { return a != nil && a.ready.Load() }

// Run serves until a termination signal or a server failure, then shuts down
// gracefully. A server failure is returned to the caller.
func (a *App) Run() error {
	a.logger.Info("auth-service started", "version", a.version,
		"addr", a.addr, "grpc_addr", a.grpcAddr)

	errCh := make(chan error, 2)
	go func() {
		if err := a.httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("http server: %w", err)
			return
		}
		errCh <- nil
	}()
	go func() {
		if err := a.grpcSrv.Serve(a.grpcListener); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			errCh <- fmt.Errorf("grpc server: %w", err)
			return
		}
		errCh <- nil
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)
	select {
	case sig := <-quit:
		a.logger.Info("shutting down", "signal", sig.String())
	case err := <-errCh:
		if err != nil {
			a.logger.Error("server failed", "error", err)
			_ = a.Shutdown()
			return err
		}
	}
	return a.Shutdown()
}

// log 返回可用的 logger。部分构建的 App（Build 中途失败）可能还没拿到
// logger，Shutdown 必须能安全走完，而不是在收尾日志上 panic。
func (a *App) log() *slog.Logger {
	if a.logger != nil {
		return a.logger
	}
	return slog.Default()
}

// Shutdown stops accepting work, drains both servers and cancels background
// workers. It is safe to call after a failed Build with a partially built App.
func (a *App) Shutdown() error {
	a.ready.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()

	// 先让健康检查转入 NOT_SERVING：排空期间管理面不应再向本实例派发新请求。
	// 空服务名与业务服务名都要登记，两者查的是不同的状态条目。
	if a.health != nil {
		for _, service := range []string{"", authServiceGRPCName} {
			a.health.SetServingStatus(service, healthpb.HealthCheckResponse_NOT_SERVING)
		}
	}

	// HTTP 与 gRPC 并行排空：串行执行会让两个上界叠加，放大关闭耗时。
	var (
		wg      sync.WaitGroup
		httpErr error
		grpcErr error
	)
	if a.httpSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := a.httpSrv.Shutdown(ctx); err != nil {
				httpErr = fmt.Errorf("http shutdown: %w", err)
			}
		}()
	}
	if a.grpcSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			done := make(chan struct{})
			go func() {
				defer close(done)
				a.grpcSrv.GracefulStop()
			}()
			select {
			case <-done:
			case <-ctx.Done():
				// 有长连接卡住 GracefulStop 时强制停止，否则会一直拖到 SIGKILL，
				// 跳过下面的 Close 让后台 worker 没有机会收尾。
				a.grpcSrv.Stop()
				<-done
				grpcErr = fmt.Errorf("grpc graceful stop: %w", ctx.Err())
			}
		}()
	}
	wg.Wait()

	err := errors.Join(httpErr, grpcErr)
	if err != nil {
		a.log().Error("graceful shutdown failed", "error", err)
	}
	a.Close()
	a.log().Info("auth-service stopped")
	return err
}

// Close cancels background workers only; shared infrastructure stays with the
// caller that opened it.
func (a *App) Close() {
	for _, c := range a.closers {
		if c != nil {
			c()
		}
	}
	a.closers = nil
}
