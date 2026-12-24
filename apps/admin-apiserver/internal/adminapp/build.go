// Package adminapp composes the admin-apiserver graph. The transport owns no
// repositories and creates no services: one Build call returns a runnable HTTP
// handler, or an error for a missing required dependency.
package adminapp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/appdomain"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/apppermission"
	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	admincred "github.com/iam-platform/iam/apps/admin-apiserver/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/domainverify"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/emailverification"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	adminlockout "github.com/iam-platform/iam/apps/admin-apiserver/internal/lockout"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/groupgrant"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// AuthClient is the full auth-service client the admin graph needs: route
// authorization plus credential revocation and lockout clearing.
type AuthClient interface {
	internalauth.AuthorizeClient
	// ValidateToken 解析 token 的权威身份（含 client_id），供应用自助面判定
	// 「调用方就是这个应用」。
	ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error)
	emailverification.Client
	GetUserLockouts(context.Context, *authpb.GetUserLockoutsRequest, ...grpc.CallOption) (*authpb.GetUserLockoutsResponse, error)
	RevokeUserTokens(context.Context, *authpb.RevokeUserTokensRequest, ...grpc.CallOption) (*authpb.RevokeUserTokensResponse, error)
	ClearLockout(context.Context, *authpb.ClearLockoutRequest, ...grpc.CallOption) (*authpb.ClearLockoutResponse, error)
}

// storeTransaction is the production adapter for compound account writes.
// db.Store reuses an active transaction through GORM savepoints, so a
// repository opening its own UoW still joins the caller's transaction.
type storeTransaction struct{ store *db.Store }

func (t storeTransaction) Within(ctx context.Context, fn func(context.Context) error) error {
	return t.store.Within(ctx, nil, fn)
}

// Infra is owned by the caller; Build wires on top of it and never closes it.
type Infra struct {
	Store       *db.Store
	AuthClient  AuthClient
	Queue       mq.Queue
	LeakChecker domain.PasswordLeakChecker
	// AuditCheckpointKey 是启动期已校验的解码密钥；空表示关闭签名检查点。
	AuditCheckpointKey []byte
}

// App is the runnable admin surface. The caller owns the HTTP server and
// shuts it down; this module owns only the graph behind Handler.
type App struct {
	Handler  http.Handler
	shutdown func(context.Context) error
	ready    atomic.Bool
}

// Ready 报告管理面是否已完成装配并可接收流量。
func (a *App) Ready() bool { return a != nil && a.ready.Load() }

// MarkNotReady 在开始排空前立即摘掉 readiness，让 /readyz 返回 503。
func (a *App) MarkNotReady() {
	if a != nil {
		a.ready.Store(false)
	}
}

// Shutdown 取消并等待模块内的后台任务，与 HTTP server 优雅关闭配合使用。
func (a *App) Shutdown(ctx context.Context) error {
	if a == nil {
		return nil
	}
	a.ready.Store(false)
	if a.shutdown == nil {
		return nil
	}
	return a.shutdown(ctx)
}

// Build constructs, wires and validates the whole admin graph. There is no
// partially composed handler to start by accident: a missing repository or
// auth client is an error here, not a 503 on the first request.
func Build(infra Infra) (*App, error) {
	// gin.New 在首次构造 router 时读取模式；必须在任何 router 创建前设置。
	gin.SetMode(gin.ReleaseMode)
	if infra.Store == nil {
		return nil, errors.New("adminapp: store is required")
	}
	if infra.AuthClient == nil {
		return nil, errors.New("adminapp: auth client is required")
	}
	if infra.Queue == nil {
		return nil, errors.New("adminapp: queue is required")
	}
	store := infra.Store

	userRepo := repository.NewGormUserRepository(store)
	orgRepo := repository.NewGormOrgRepository(store)
	memberRepo := repository.NewGormMemberRepository(store)
	scopeResolver := datascope.New(store)
	memberSvc := service.NewMemberService(memberRepo, scopeResolver)
	tokenRepo := repository.NewGormSCIMTokenRepository(store)

	tenantRepo := repository.NewGormTenantRepository(store)
	tenantSvc := service.NewTenantService(tenantRepo)
	userSvc := service.NewUserService(service.UserServiceDeps{
		Repo: userRepo, OrgRepo: orgRepo, Policies: tenantSvc,
		LockoutReader: adminlockout.NewGRPCReader(infra.AuthClient),
		Verification:  emailverification.New(infra.AuthClient),
		Revocation:    admincred.NewAccountRevoker(infra.AuthClient),
		Publisher:     service.NewUserEventPublisher(infra.Queue),
		Reporter:        service.SlogEventReporter{},
		AssignmentScope: scopeResolver,
		Members:         memberRepo,
		LockoutClearer:  adminlockout.NewGRPCClearer(infra.AuthClient),
		Transaction:     storeTransaction{store: store},
		LeakChecker:     infra.LeakChecker,
		PasswordHistory: passwordhistory.New(passwordhistory.NewGormStore(store)),
		Recorder:        uow.New(store),
	})

	abacRepo := repository.NewGormABACPolicyStore(store)
	abacSvc := service.NewABACService(abacRepo, nil)
	rbacRepo := repository.NewGormRBACRepository(store)
	rbacSvc := service.NewRBACAdminService(rbacRepo, userRepo, orgRepo, scopeResolver, repository.NewGormRoleDelegationRepository(store))
	groupGrantSvc := service.NewGroupGrantService(
		repository.NewGormGroupGrantRepository(store), groupgrant.NewReader(store), scopeResolver)
	orgSvc := service.NewOrgService(orgRepo, uow.New(store), scopeResolver)
	appRepo := repository.NewGormAppRepository(store)
	rbacSvc.WithServiceAccounts(appRepo)
	domainRepo := repository.NewGormVerifiedDomainRepository(store)
	domainSvc := service.NewAppDomainService(domainRepo, domainverify.NewHTTPFetcher())
	appSvc := service.NewAppService(appRepo, domainSvc)
	idpSvc := service.NewIdPService(repository.NewGormIdentityProviderRepository(store))
	tokenSvc := service.NewSCIMTokenService(tokenRepo, userSvc, scopeResolver)
	analyticsSvc := service.NewAnalyticsService(repository.NewGormAnalyticsRepository(store))
	pendingSvc := service.NewPendingService(repository.NewGormPendingRepository(store))
	auditSvc, err := service.NewAuditService(
		repository.NewGormAuditRepository(store), store, infra.AuditCheckpointKey)
	if err != nil {
		return nil, fmt.Errorf("adminapp: audit checkpoint key: %w", err)
	}
	webhookSvc := service.NewWebhookService(repository.NewGormWebhookRepository(store), store)
	brandingSvc := service.NewBrandingService(repository.NewGormBrandingRepository(store), uow.New(store))
	appBrandingRepo := repository.NewGormAppBrandingRepository(store)
	appBrandingSvc := service.NewAppBrandingService(
		appBrandingRepo, appBrandingRepo, tenantbranding.NewGormReader(store), uow.New(store))

	adminRouter := handler.NewRouter(handler.RouterDeps{
		TenantSvc: tenantSvc, OrgSvc: orgSvc, UserSvc: userSvc, MemberSvc: memberSvc,
		ABACSvc: abacSvc, ABACChecker: internalauth.NewContextChecker(),
		RBACAdminSvc: rbacSvc, GroupGrantSvc: groupGrantSvc, AppSvc: appSvc, AnalyticsSvc: analyticsSvc, PendingSvc: pendingSvc,
		AuditSvc: auditSvc, WebhookSvc: webhookSvc, BrandingSvc: brandingSvc,
		AppBrandingSvc: appBrandingSvc, IdPSvc: idpSvc, SCIMTokenSvc: tokenSvc,
		IdentityMappings: fedbinding.NewBindingStore(store),
		Scopes:           scopeResolver,
		Auth:             infra.AuthClient,
	})
	// 应用自助面：调用方是应用自身的 client_credentials token，与管理面
	// 会话鉴权是两套语义，因此单独挂载而不是塞进管理面中间件。
	appPermissionSvc := service.NewAppPermissionService(
		repository.NewGormAppPermissionRepository(store), appRepo)
	appDomainRouter := appdomain.NewRouter(infra.AuthClient, appRepo, domainSvc)
	// 跨租户域名生命周期定时复验：自动推进到期状态并对待复验域名执行一次复验。
	lifecycleCtx, lifecycleCancel := context.WithCancel(context.Background())
	lifecycleDone := make(chan struct{})
	go func() {
		defer close(lifecycleDone)
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-lifecycleCtx.Done():
				return
			case <-ticker.C:
				if err := domainSvc.ApplyLifecycle(lifecycleCtx, 50); err != nil && !errors.Is(err, context.Canceled) {
					slog.Warn("app domain lifecycle sweep failed", "error", err)
				}
			}
		}
	}()
	app := &App{shutdown: func(ctx context.Context) error {
		lifecycleCancel()
		select {
		case <-lifecycleDone:
		case <-ctx.Done():
		}
		return appDomainRouter.Shutdown(ctx)
	}}
	scimProvisioner := userSvc.SCIMProvisioner(
		repository.NewGormSCIMGroupRepository(store),
		repository.NewGormSCIMUserExtRepository(store),
	)
	router := handler.NewCombinedRouter(adminRouter, scim.NewRouter(scimProvisioner, tokenRepo)).
		WithAppSelfService(apppermission.NewRouter(infra.AuthClient, appRepo, appPermissionSvc)).
		WithAppDomainSelfService(appDomainRouter).
		WithHealth(app.Ready)
	app.Handler = httpmiddleware.CORS(httpmiddleware.CORSFromEnv())(router)
	app.ready.Store(true)
	return app, nil
}
