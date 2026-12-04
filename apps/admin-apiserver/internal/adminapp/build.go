// Package adminapp composes the admin-apiserver graph. The transport owns no
// repositories and creates no services: one Build call returns a runnable HTTP
// handler, or an error for a missing required dependency.
package adminapp

import (
	"context"
	"errors"
	"net/http"

	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	admincred "github.com/iam-platform/iam/apps/admin-apiserver/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/emailverification"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	adminlockout "github.com/iam-platform/iam/apps/admin-apiserver/internal/lockout"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/db"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

// AuthClient is the full auth-service client the admin graph needs: route
// authorization plus credential revocation and lockout clearing.
type AuthClient interface {
	internalauth.AuthorizeClient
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
	Store      *db.Store
	AuthClient AuthClient
}

// App is the runnable admin surface. The caller owns the HTTP server and
// shuts it down; this module owns only the graph behind Handler.
type App struct {
	Handler http.Handler
}

// Build constructs, wires and validates the whole admin graph. There is no
// partially composed handler to start by accident: a missing repository or
// auth client is an error here, not a 503 on the first request.
func Build(infra Infra) (*App, error) {
	if infra.Store == nil {
		return nil, errors.New("adminapp: store is required")
	}
	if infra.AuthClient == nil {
		return nil, errors.New("adminapp: auth client is required")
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
	userSvc := service.NewUserService(userRepo, orgRepo, tenantSvc)
	userSvc.SetAssignmentScope(scopeResolver, memberRepo)
	userSvc.SetTransaction(storeTransaction{store: store})
	userSvc.SetRevocation(credentialrevocation.New(
		admincred.NewGRPCSink(infra.AuthClient), nil, credentialrevocation.DefaultRevocationTTL))
	userSvc.SetLockoutClearer(adminlockout.NewGRPCClearer(infra.AuthClient))
	userSvc.SetLockoutReader(adminlockout.NewGRPCReader(infra.AuthClient))
	userSvc.SetEmailVerificationRequester(emailverification.New(infra.AuthClient))

	abacRepo := repository.NewGormABACPolicyStore(store)
	abacSvc := service.NewABACService(abacRepo)
	rbacRepo := repository.NewGormRBACRepository(store)
	rbacSvc := service.NewRBACAdminService(rbacRepo)
	rbacSvc.SetEntityLookup(userRepo, orgRepo)
	rbacSvc.UseDelegation(scopeResolver, repository.NewGormRoleDelegationRepository(store))
	orgSvc := service.NewOrgService(orgRepo)
	orgSvc.SetUnitOfWork(uow.New(store))
	appSvc := service.NewAppService(repository.NewGormAppRepository(store))
	idpSvc := service.NewIdPService(repository.NewGormIdentityProviderRepository(store))
	tokenSvc := service.NewSCIMTokenService(tokenRepo, userSvc)
	analyticsSvc := service.NewAnalyticsService(repository.NewGormAnalyticsRepository(store))
	brandingSvc := service.NewBrandingService(repository.NewGormBrandingRepository(store), uow.New(store))

	adminRouter := handler.NewRouter(
		tenantSvc, orgSvc, userSvc,
		handler.WithAuth(infra.AuthClient),
		handler.WithABAC(abacSvc, internalauth.NewContextChecker()),
		handler.WithRBACAdmin(rbacSvc),
		handler.WithMembers(memberSvc),
		handler.WithApps(appSvc),
		handler.WithAnalytics(analyticsSvc),
		handler.WithBranding(brandingSvc),
		handler.WithFederationConfig(idpSvc, tokenSvc),
		handler.WithIdentityMappings(fedbinding.NewBindingStore(store)),
	)
	router := handler.NewCombinedRouter(adminRouter, scim.NewRouter(
		userSvc, userRepo, tokenRepo,
		repository.NewGormSCIMGroupRepository(store),
		repository.NewGormSCIMUserExtRepository(store),
	))
	return &App{Handler: httpmiddleware.CORS(httpmiddleware.CORSFromEnv())(router)}, nil
}
