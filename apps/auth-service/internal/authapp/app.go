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
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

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
	closers      []func()
}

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

// Shutdown stops accepting work, drains both servers and cancels background
// workers. It is safe to call after a failed Build with a partially built App.
func (a *App) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := a.httpSrv.Shutdown(ctx)
	if err != nil {
		a.logger.Error("graceful shutdown failed", "error", err)
	}
	if a.health != nil {
		a.health.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	}
	if a.grpcSrv != nil {
		a.grpcSrv.GracefulStop()
	}
	a.Close()
	a.logger.Info("auth-service stopped")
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
