// Command admin-apiserver 提供管理面 REST API。
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/adminapp"
	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/seed"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/passwordleak"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)
	if err := run(logger); err != nil {
		logger.Error("admin-apiserver exited with error", "error", err)
		os.Exit(1)
	}
}

// run owns all startup resources so deferred cleanup always executes before
// main decides the process exit code.
func run(logger *slog.Logger) error {
	initializeOnly := flag.Bool("initialize-only", false, "apply IAM_SEED_FILE transactionally and exit without starting servers")
	flag.Parse()

	cfg, err := LoadConfig()
	if err != nil {
		return fmt.Errorf("invalid admin configuration: %w", err)
	}

	gdb, err := db.Open(cfg.DBDriver, cfg.DBDSN)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		return fmt.Errorf("get sql db: %w", err)
	}
	defer sqlDB.Close()

	store := db.New(gdb)
	if *initializeOnly && cfg.SeedFile == "" {
		return errors.New("initialize-only requires IAM_SEED_FILE")
	}

	// 启动期种子（可选）：设置 IAM_SEED_FILE 时幂等创建 superadmin / 租户 / 角色等。
	// 失败即退出，绝不带着半成品种子继续服务；未设置时行为完全不变。
	if cfg.SeedFile != "" {
		seedFile, err := seed.LoadFromFile(cfg.SeedFile)
		if err != nil {
			return fmt.Errorf("load seed file %q: %w", cfg.SeedFile, err)
		}
		result, err := seed.Apply(context.Background(), store, seedFile)
		if err != nil {
			return fmt.Errorf("apply seed %q: %w", cfg.SeedFile, err)
		}
		logger.Info("seed applied", "path", cfg.SeedFile, "tenants", result.Tenants,
			"orgs", result.Orgs, "roles", result.Roles, "users", result.Users,
			"memberships", result.Memberships,
			"permissions", result.Permissions, "bindings", result.RoleBindings,
			"role_permissions", result.RolePermissions)
	}
	if *initializeOnly {
		return nil
	}

	// 管理面通过 gRPC 调用 auth-service 做权威鉴权，不直接读 token/session/user 表。
	// TLS 未配置时保持内网明文；配置了 CA/证书后自动启用 TLS/mTLS。
	authAddr := cfg.AuthGRPCTarget
	creds, err := internalauth.ClientCredentials(
		cfg.AuthGRPCTLSCertFile, cfg.AuthGRPCTLSKeyFile,
		cfg.AuthGRPCTLSCAFile, cfg.AuthGRPCTLSServerName)
	if err != nil {
		return fmt.Errorf("configure grpc credentials: %w", err)
	}
	// 长连接空闲时发送 HTTP/2 ping，避免 LB/NAT 静默回收后首次请求 502。
	// 服务端在 authapp.Build 中配置了匹配的 enforcement policy。
	authConn, err := grpc.NewClient(authAddr,
		grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true,
		}),
		grpc.WithChainUnaryInterceptor(internalauth.NewResilientInterceptor(cfg.Resilience)))
	if err != nil {
		return fmt.Errorf("connect auth-service %q: %w", authAddr, err)
	}
	defer authConn.Close()
	if cfg.AuthGRPCHealthCheck {
		healthCtx, cancel := context.WithTimeout(context.Background(), cfg.AuthGRPCHealthTimeout)
		if err := internalauth.CheckHealth(healthCtx, authConn, "iam.auth.v1.AuthService"); err != nil {
			logger.Warn("auth-service health check failed", "error", err)
		}
		cancel()
	}
	// 重试/熔断由连接级 interceptor 统一承担；调用方只持有它实际用到的 3 个 RPC。
	authClient := authpb.NewAuthServiceClient(authConn)

	queue, err := mq.Open(cfg.MQDriver)
	if err != nil {
		return fmt.Errorf("open queue (driver %s): %w", cfg.MQDriver, err)
	}
	defer queue.Close()

	leakChecker, err := passwordleak.FromEnv()
	if err != nil {
		return fmt.Errorf("invalid password leak configuration: %w", err)
	}

	// 一个组合模块装配整个 graph：transport 不再持有仓储，也不再自行 new service。
	app, err := adminapp.Build(adminapp.Infra{
		Store: store, AuthClient: authClient, Queue: queue, LeakChecker: leakChecker,
		AuditCheckpointKey: cfg.AuditCheckpointKey,
	})
	if err != nil {
		return fmt.Errorf("build admin graph: %w", err)
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           app.Handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	srvErrCh := make(chan error, 1)
	go func() {
		logger.Info("admin-apiserver started", "version", version, "addr", cfg.Addr, "auth_grpc", authAddr, "db_driver", cfg.DBDriver)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErrCh <- err
			return
		}
		srvErrCh <- nil
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)
	select {
	case sig := <-quit:
		logger.Info("shutting down", "signal", sig.String())
	case err := <-srvErrCh:
		if err != nil {
			logger.Error("server failed", "error", err)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = app.Shutdown(ctx)
			return fmt.Errorf("http server: %w", err)
		}
	}

	app.MarkNotReady()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srvErr := srv.Shutdown(ctx)
	appErr := app.Shutdown(ctx)
	if appErr != nil {
		logger.Error("background shutdown failed", "error", appErr)
	}
	if srvErr != nil {
		logger.Error("graceful shutdown failed", "error", srvErr)
		return fmt.Errorf("graceful shutdown: %w", srvErr)
	}
	logger.Info("admin-apiserver stopped")
	return nil
}
