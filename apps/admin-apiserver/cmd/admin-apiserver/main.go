// Command admin-apiserver 提供管理面 REST API。
package main

import (
	"context"
	"errors"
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
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	addr := env("ADMIN_ADDR", ":8081")
	dbDriver := env("DB_DRIVER", "postgres")
	dbDSN := env("DB_DSN", "postgres://iam:iam_dev@localhost:5432/iam?sslmode=disable")

	gdb, err := db.Open(dbDriver, dbDSN)
	if err != nil {
		logger.Error("open database failed", "error", err)
		os.Exit(1)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		logger.Error("get sql db failed", "error", err)
		os.Exit(1)
	}
	defer sqlDB.Close()

	store := db.New(gdb)

	// 启动期种子（可选）：设置 IAM_SEED_FILE 时幂等创建 superadmin / 租户 / 角色等。
	// 失败即退出，绝不带着半成品种子继续服务；未设置时行为完全不变。
	if seedPath := os.Getenv("IAM_SEED_FILE"); seedPath != "" {
		seedFile, err := seed.LoadFromFile(seedPath)
		if err != nil {
			logger.Error("load seed file failed", "path", seedPath, "error", err)
			os.Exit(1)
		}
		result, err := seed.Apply(context.Background(), store, seedFile)
		if err != nil {
			logger.Error("apply seed failed", "path", seedPath, "error", err)
			os.Exit(1)
		}
		logger.Info("seed applied", "path", seedPath, "tenants", result.Tenants,
			"orgs", result.Orgs, "roles", result.Roles, "users", result.Users,
			"permissions", result.Permissions, "bindings", result.RoleBindings,
			"role_permissions", result.RolePermissions)
	}

	// 管理面通过 gRPC 调用 auth-service 做权威鉴权，不直接读 token/session/user 表。
	// TLS 未配置时保持内网明文；配置了 CA/证书后自动启用 TLS/mTLS。
	authAddr := authGRPCTarget()
	creds, err := internalauth.ClientCredentials(
		os.Getenv("ADMIN_AUTH_GRPC_TLS_CERT_FILE"), os.Getenv("ADMIN_AUTH_GRPC_TLS_KEY_FILE"),
		os.Getenv("ADMIN_AUTH_GRPC_TLS_CA_FILE"), os.Getenv("ADMIN_AUTH_GRPC_TLS_SERVER_NAME"))
	if err != nil {
		logger.Error("configure grpc credentials failed", "error", err)
		os.Exit(1)
	}
	authConn, err := grpc.NewClient(authAddr, grpc.WithTransportCredentials(creds))
	if err != nil {
		logger.Error("connect auth-service failed", "error", err, "addr", authAddr)
		os.Exit(1)
	}
	defer authConn.Close()
	if os.Getenv("AUTH_GRPC_HEALTH_CHECK") == "true" {
		timeout := time.Duration(internalauth.EnvInt("AUTH_GRPC_HEALTH_TIMEOUT_MS", 1000)) * time.Millisecond
		healthCtx, cancel := context.WithTimeout(context.Background(), timeout)
		if err := internalauth.CheckHealth(healthCtx, authConn, "iam.auth.v1.AuthService"); err != nil {
			logger.Warn("auth-service health check failed", "error", err)
		}
		cancel()
	}
	// 重试只针对传输类瞬时错误；熔断打开后快速失败，由 middleware 映射为 AUTH_UNAVAILABLE。
	authClient := internalauth.NewResilientClient(
		authpb.NewAuthServiceClient(authConn), internalauth.ResilienceConfigFromEnv())

	// 一个组合模块装配整个 graph：transport 不再持有仓储，也不再自行 new service。
	app, err := adminapp.Build(adminapp.Infra{Store: store, AuthClient: authClient})
	if err != nil {
		logger.Error("build admin graph failed", "error", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           app.Handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("admin-apiserver started", "version", version, "addr", addr, "auth_grpc", authAddr, "db_driver", dbDriver)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown failed", "error", err)
		os.Exit(1)
	}
	logger.Info("admin-apiserver stopped")
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// authGRPCTarget 是 admin 拨号访问 auth-service 的目标地址，与 auth 的监听地址分离。
func authGRPCTarget() string {
	return env("AUTH_GRPC_TARGET", "localhost:18090")
}
