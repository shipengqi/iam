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
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/policychange"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/seed"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/mq"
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

	// MQ 用于策略变更广播；驱动与 worker 共用，默认 memory 便于本地运行。
	mqDriver := env("MQ_DRIVER", "memory")
	queue, err := mq.Open(mqDriver)
	if err != nil {
		logger.Error("open queue failed", "driver", mqDriver, "error", err)
		os.Exit(1)
	}
	defer queue.Close()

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

	userRepo := repository.NewGormUserRepository(store)
	orgRepo := repository.NewGormOrgRepository(store, queue)
	tokenRepo := repository.NewGormSCIMTokenRepository(store)
	// 策略变更统一编排：递增 tenant.policy_version + 广播带真实版本的 policy.changed。
	// 组织树 / ABAC / 将来的角色绑定写端点都经此，保证版本对账对 RBAC 变更有效。
	tenantRepo := repository.NewGormTenantRepository(store)
	policyChange := policychange.New(tenantRepo, queue)
	orgRepo.SetPolicyChange(policyChange)
	// 租户地域/策略变更与组织/RBAC 变更共用同一策略变更编排：保证 version
	// 原子递增 + 广播真实版本，避免 service 层 stale 读-改-写回退版本。
	tenantSvc := service.NewTenantService(tenantRepo)
	tenantSvc.SetVersionBumper(policyChange)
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
	// 策略判定已集中在 auth-service：admin 只保留 ABAC 策略的 CRUD（abacRepo），
	// 资源鉴权经 GRPCAuthorizer 调 auth-service 的 Authorize RPC。
	// 策略变更由 policyEvents 广播 policy.changed，所有 auth-service 实例重载快照。
	abacRepo := repository.NewGormABACPolicyStore(store)
	policyEvents := internalauth.NewPolicyEventPublisher(queue)
	// 角色/权限/绑定写端点：写成功后递增 policy_version + 广播真实版本。
	rbacRepo := repository.NewGormRBACRepository(store)
	rbacSvc := service.NewRBACAdminService(rbacRepo)
	// 绑定写端点校验 user/role/org 属于当前租户，防止跨租户 ID 被绑进本租户。
	rbacSvc.SetEntityLookup(userRepo, orgRepo)
	rbacSvc.SetNotifier(func(ctx context.Context, affected ...string) {
		tenantID, err := db.ResolveTenant(ctx)
		if err != nil {
			logger.Warn("resolve tenant for policy bump failed", "error", err)
			return
		}
		if _, err := policyChange.Bump(ctx, tenantID, affected...); err != nil {
			logger.Warn("bump rbac policy version failed", "error", err, "tenant", tenantID)
		}
	})
	adminRouter := handler.NewRouter(
		tenantSvc,
		service.NewOrgService(orgRepo),
		userSvc,
		handler.WithAuth(authClient),
		handler.WithABAC(abacRepo, internalauth.NewContextChecker()),
		handler.WithPolicyEvents(policyEvents),
		handler.WithPolicyChange(policyChange),
		handler.WithRBACAdmin(rbacSvc, rbacRepo),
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
		Handler:           httpmiddleware.CORS(httpmiddleware.CORSFromEnv())(router),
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
