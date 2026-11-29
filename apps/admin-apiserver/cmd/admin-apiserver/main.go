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

	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	admincred "github.com/iam-platform/iam/apps/admin-apiserver/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	adminlockout "github.com/iam-platform/iam/apps/admin-apiserver/internal/lockout"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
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

	// MQ 用于策略变更广播；驱动与 worker 共用，默认 memory 便于本地运行。
	mqDriver := env("MQ_DRIVER", "memory")
	queue, err := mq.Open(mqDriver)
	if err != nil {
		logger.Error("open queue failed", "driver", mqDriver, "error", err)
		os.Exit(1)
	}
	defer queue.Close()
	subCtx, subCancel := context.WithCancel(context.Background())
	defer subCancel()

	// 管理面通过 gRPC 调用 auth-service 做权威鉴权，不直接读 token/session/user 表。
	// TLS 未配置时保持内网明文；配置了 CA/证书后自动启用 TLS/mTLS。
	authAddr := env("AUTH_GRPC_ADDR", "localhost:18090")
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

	userRepo := repository.NewGormUserRepository(store)
	orgRepo := repository.NewGormOrgRepository(store, queue)
	tokenRepo := repository.NewGormSCIMTokenRepository(store)
	// 管理 REST 与 SCIM 共用同一 UserService：作废顺序/失败策略由 platform 深模块持有，
	// 跨服务投递经 GRPCSink；gRPC 失败或 Revoked:false 伪成功均映射为 503。
	userSvc := service.NewUserService(userRepo, orgRepo)
	userSvc.SetRevocation(credentialrevocation.New(
		admincred.NewGRPCSink(authClient), nil, credentialrevocation.DefaultRevocationTTL))
	// 管理员解锁必须清 auth-service 的 Redis 计数，不能只改 users 上的展示列。
	userSvc.SetLockoutClearer(adminlockout.NewGRPCClearer(authClient))
	// 用户变更事件必须真实投递：停用/删除/改绑后其他实例据此清会话。
	// 投递发生在写库之后，属非关键步骤——失败由 UserService 的 Reporter 记日志，
	// 不回滚、不上抛（详见 service.UserService.publish 的语义说明）。
	userSvc.SetEventPublisher(service.NewUserEventPublisher(queue))
	// RBAC + ABAC 共用同一 Enforcer：CheckWithAttributes 内部先做组织维度 RBAC，再叠加属性策略。
	// 授权编排只有一份（internalauth.RequireAuthorization → authorize）；生产只注册 ABAC 这一个，
	// 不要再叠加 handler.WithRBAC：否则同一请求会两次调用 checker、两次注入 WithOrg。
	// 仅需组织维度的场景用 internalauth.RequireAuthorization(engine, internalauth.IntentOrgOnly)
	// 作单一入口；该入口无法经 handler.RouterOption 注入（router.go 不在本轮改动范围），故此处保持单挂。
	policyStore := repository.NewGormPolicyStore(store)
	abacRepo := repository.NewGormABACPolicyStore(store)
	cacheTTL := time.Duration(internalauth.EnvInt("POLICY_CACHE_TTL_SECONDS", 30)) * time.Second
	authEngine := iamrbac.NewWithTTL(policyStore, cacheTTL)
	// 统一快照失效 seam：MQ 事件与本地 CRUD 都经此驱动所有已注册快照 adapter。
	// 各快照自身的 version 对账与 TTL 过期仍留在 implementation 内兜底。
	freshness := internalauth.NewSnapshotFreshness(authEngine)
	if err := internalauth.StartPolicyInvalidator(subCtx, queue, freshness, env("ADMIN_INSTANCE_ID", "iam-admin")); err != nil {
		logger.Warn("subscribe policy events failed", "error", err)
	}
	policyEvents := internalauth.NewPolicyEventPublisher(queue)
	adminRouter := handler.NewRouter(
		service.NewTenantService(repository.NewGormTenantRepository(store)),
		service.NewOrgService(orgRepo),
		userSvc,
		handler.WithAuth(authClient),
		handler.WithABAC(abacRepo, authEngine),
		handler.WithPolicyEvents(policyEvents),
		handler.WithSnapshotFreshness(freshness),
		handler.WithAnalytics(service.NewAnalyticsService(repository.NewGormAnalyticsRepository(store))),
		handler.WithFederationConfig(repository.NewGormIdentityProviderRepository(store), tokenRepo),
	)
	router := handler.NewCombinedRouter(adminRouter, scim.NewRouter(
		userSvc, userRepo, tokenRepo,
		repository.NewGormSCIMGroupRepository(store),
		repository.NewGormSCIMUserExtRepository(store),
	))

	srv := &http.Server{
		Addr:              addr,
		Handler:           router,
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
