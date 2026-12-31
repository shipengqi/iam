package authapp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/gin-gonic/gin"
	"net"
	"net/http"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/accountrecovery"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authz"
	"github.com/iam-platform/iam/apps/auth-service/internal/backchannel"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/dpop"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/loginrisk"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oauthauthorization"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/orgmfapolicy"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/selfservice"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionlogout"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantresolver"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/brandresolve"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/passwordhistory"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
	"github.com/iam-platform/iam/packages/go/platform/terms"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/keepalive"
)

// Infra is the shared infrastructure owned by the caller. Build wires the
// graph on top of it and never closes it.
type Infra struct {
	Store *db.Store
	SQLDB *sql.DB
	Redis *redis.Client
	Queue mq.Queue
}

// Build constructs, wires and validates the whole auth-service graph. Every
// module receives its dependencies through one constructor value, so the
// interface states what production actually requires.
func Build(ctx context.Context, cfg Config, infra Infra) (*App, error) {
	// gin.New 在首次构造 router 时读取模式；必须在任何 router 创建前设置，
	// 否则首个 gin.New 会在 debug 模式实例化并输出调试日志。
	gin.SetMode(gin.ReleaseMode)
	logger := slog.Default()
	app := &App{logger: logger, version: cfg.Version, addr: cfg.Addr, grpcAddr: cfg.GRPCAddr}
	ok := false
	defer func() {
		if !ok {
			app.Close()
		}
	}()
	store, rdb := infra.Store, infra.Redis
	userStore := usecase.NewGormUserStore(store)

	// 租户准入是全进程唯一实例；必须先于所有消费者构造。
	admission := tenantadmission.NewRequestMemoized(
		tenantadmission.NewService(tenantadmission.NewGormTenantSource(store), cfg.Region, 0))
	termsService := terms.New(terms.NewGormStore(store))
	captchas := captcha.NewRedisStore(rdb)
	// 验证码 module 全进程唯一实例：签发挑战与校验答案共用同一 Store，
	// mode 只在 Check/Issue 内部从已准入配置读取。
	captchaGate := captcha.NewGate(captchas)
	// 风险评估与成功登录事实共用同一个 Redis：辅助信号故障时只跳过该信号，
	// 核心失败计数仍来自 lockout。
	loginRisk := loginrisk.New(rdb)
	lockBackend := lockout.NewRedisBackend(rdb)
	lockouts := lockout.NewService(lockBackend, 24*time.Hour)
	// MFA 挑战的 TTL 与失败上限按租户策略生效；adapter 放在装配层，
	// 避免 mfachallenge 反向依赖 tenantadmission。
	challengeStore := mfachallenge.NewRedisStore(rdb,
		mfachallenge.WithPolicySource(admissionChallengePolicy{admission: admission}))
	factorReader := authn.NewGormFactorReader(store)
	orgPolicyReader := orgmfapolicy.NewGormReader(store)
	authUC := usecase.New(usecase.Deps{
		Reader: userStore, Writer: userStore, Captchas: captchaGate, Lockout: lockouts,
		Risk: loginRisk, Admission: admission, Challenges: challengeStore, Factors: factorReader,
		OrgPolicies: orgPolicyReader, LeakChecker: cfg.LeakChecker, Terms: termsService,
	})

	// 撤销状态存 Redis；凭据代际是 DB 中的权威版本；客户端策略来自 DB。
	// 三者组合成唯一的凭据门禁，签发/验签/轮换链都只问它。
	revocations := oidc.NewRedisRevocationStore(rdb)
	credentialStates := credentialstate.New(store)
	clients := handler.NewGormClientReader(store)
	// 生产门禁的唯一实例：请求级去重只合并同一请求内完全相同的事实集合，
	// 不削弱任何权威判定，也不跨请求存活。
	// OAuth 授权同意：租户策略决定是否强制，撤销通过凭据门禁即时生效。
	consents := consent.New(consent.NewGormStore(store))
	grantChecker := &consent.GateChecker{
		Service: consents,
		RequiresGrant: func(ctx context.Context, tenantID string) (bool, error) {
			adm, err := admission.Admit(ctx, tenantID)
			if err != nil {
				return false, err
			}
			return adm.Config().Auth.ConsentRequired, nil
		},
	}
	credentialGate := credentialgate.Memoized(
		oidc.NewGateWithGrants(credentialStates, clients, revocations, cfg.ResourceAudience, grantChecker))
	sessionStore := sso.NewVersionedStore(sso.NewRedisStore(rdb), credentialStates)
	gdprService := gdpr.New(gdpr.NewGormStore(store), sessionStore)
	one := onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts)
	transactions := authtxn.New(one)
	// PAR 与授权事务共用同一个一次性凭据后端：原子消费、TTL 与故障分类只有一份实现。
	pushedRequests := parstore.New(one)
	sessionIss, err := sessionissue.NewWithTransactions(admission, sessionStore, transactions)
	if err != nil {
		return nil, fmt.Errorf("init session issuance: %w", err)
	}
	credRevocation := platformcred.New(
		authcred.NewRedisSink(revocations, sessionStore, credentialStates), nil, oidc.DefaultRevocationTTL)

	// 租户列表既用于策略预热，也用于启动时为每个租户准备独立签名密钥。
	versionSource := policysnapshot.NewGormVersionSource(store)
	bootstrapCtx, bootstrapCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer bootstrapCancel() // 装配期所有返回路径都释放；预热完成后 ctx 不再使用。
	knownTenants, err := versionSource.ListTenants(bootstrapCtx)
	if err != nil {
		return nil, fmt.Errorf("list tenants for policy warmup: %w", err)
	}

	// 签名密钥按租户从 DB 加载并持久化，供多副本共享。
	keyStore := oidc.NewGormKeyStore(store)
	keys := oidc.NewKeyManagerWithStore(cfg.Issuer, credentialGate, keyStore, cfg.ResourceAudience)
	generated, err := oidc.EnsureActiveKey(ctx, keys, keyStore, knownTenants...)
	if err != nil {
		return nil, fmt.Errorf("ensure active signing key: %w", err)
	}
	if generated > 0 {
		logger.Info("generated and persisted initial signing keys", "count", generated)
	}
	refreshStore := oidc.NewVersionedRefreshStore(one, credRevocation, credentialGate, oidc.NewRedisCommitBackend(rdb))
	flow := oidc.NewFlow(oidc.NewCodeStore(one), refreshStore, keys, admission, clients)

	limits := map[string]ratelimit.Policy{}
	for scope, policy := range ratelimit.DefaultPolicies {
		limits[scope] = policy
	}
	limits["login"] = ratelimit.Policy{Limit: cfg.RateLimitLogin, Window: time.Minute}
	limits["token"] = ratelimit.Policy{Limit: cfg.RateLimitToken, Window: time.Minute}
	limiter := ratelimit.New(rdb, limits)

	auditor := notify.NewAuditor(outbox.NewWriter(store))
	// Completion adapters receive this auditor when constructed below.
	mailer, err := newMailer(cfg)
	if err != nil {
		return nil, err
	}
	// 邮件与公开端点共用同一个已发布品牌读取点；草稿由管理端另行发布。
	brandReader := tenantbranding.NewGormReader(store)
	pwdHistory := passwordhistory.New(passwordhistory.NewGormStore(store))
	mailRenderer := mail.NewTemplateRenderer()
	// 异步投递复用 outbox：发信失败由 relay 重试，审计与通知都不阻塞主链路。
	resetSvc := accountrecovery.NewService(accountrecovery.Deps{
		Users: userStore, Writer: userStore, Store: accountrecovery.NewRedisStore(rdb),
		Throttle: limiter, Captchas: captchaGate, Mailer: mailer,
		Admission: admission, Completion: accountrecovery.NewGormCompletion(store), Sessions: sessionStore, Lockouts: lockouts, PagesURL: cfg.PagesBaseURL,
		Publisher: outbox.NewWriter(store), Auditor: auditor,
		Renderer: mailRenderer, Brands: brandReader, LeakChecker: cfg.LeakChecker,
		PasswordHistory: pwdHistory,
	})

	mfaStore, err := mfa.NewGormSecretStore(store, cfg.MFASecretKey)
	if err != nil {
		return nil, fmt.Errorf("init MFA store: %w", err)
	}
	mfaManager := mfa.NewManager(cfg.Issuer, mfaStore)

	var waManager *webauthn.Manager
	if waCfg, waErr := webauthn.ConfigFromIssuer(cfg.Issuer); waErr == nil {
		waManager, waErr = webauthn.NewManager(waCfg, webauthn.NewGormUserStore(store),
			webauthn.NewGormCredentialStore(store), webauthn.NewRedisSessionStore(rdb))
		if waErr != nil {
			logger.Error("init webauthn failed", "error", waErr)
		}
	} else {
		logger.Warn("webauthn disabled", "error", waErr)
	}

	selfService := selfservice.New(selfservice.Deps{
		Admission:       admission,
		Policy:          authUC,
		Completion:      authUC.Completion(),
		Users:           userStore,
		PasswordHistory: pwdHistory,
		LeakChecker:     cfg.LeakChecker,
		MFA:             mfaManager,
		Passkeys:        waManager,
		Identities:      selfservice.NewGormIdentityPresence(store),
		Transactions:    selfservice.NewGormTransactions(store),
		Sessions:        sessionStore,
		SessionIss:      sessionIss,
		Limiter:         limiter,
		Lockouts:        lockouts,
		Brands:          brandReader,
		Renderer:        mailRenderer,
	})

	// 角色快照从 DB 预热；每次授权校验主库版本，MQ 失效与对账只加速重载。
	policySnapshots := policysnapshot.NewWithStore(policysnapshot.NewGormSource(store), cfg.PolicyTTL)
	reconciler := policysnapshot.NewReconciler(policySnapshots, versionSource, cfg.Reconcile)
	if err := policySnapshots.WarmUp(bootstrapCtx, knownTenants); err != nil {
		return nil, fmt.Errorf("policy snapshot warmup: %w", err)
	}
	if err := reconciler.RecordLoaded(bootstrapCtx, knownTenants); err != nil {
		return nil, fmt.Errorf("record policy versions: %w", err)
	}
	logger.Info("policy snapshots warmed", "tenants", len(knownTenants))

	queue := infra.Queue
	subCtx, subCancel := context.WithCancel(context.Background())
	// 关闭顺序：先取消，再等待对账循环真正退出，避免关闭后仍有后台写入。
	app.closers = append(app.closers, subCancel, reconciler.Start(subCtx))
	instanceID := cfg.InstanceID
	if instanceID == "" {
		var suffix [8]byte
		_, _ = rand.Read(suffix[:])
		instanceID = "iam-auth-" + hex.EncodeToString(suffix[:])
	}
	onPolicy := func(eventCtx context.Context, ev mq.Event) error {
		var payload struct {
			Version int64 `json:"version"`
		}
		_ = json.Unmarshal(ev.Payload, &payload)
		logger.Info("policy hint received", "instance", instanceID, "event", ev.ID,
			"tenant", ev.TenantID, "version", payload.Version)
		return reconciler.HandlePolicyEvent(eventCtx, ev)
	}
	// 每个 auth 副本用独立临时队列；共享工作队列会让一个副本吃掉发给所有副本的失效消息。
	if hints, ok := queue.(mq.HintSubscriber); ok {
		err = hints.SubscribeHint(subCtx, "policy", instanceID, onPolicy)
	} else {
		err = queue.Subscribe(subCtx, "policy", instanceID, onPolicy)
	}
	if err != nil {
		logger.Warn("subscribe policy events failed", "error", err)
	} else {
		logger.Info("policy hints subscribed", "driver", cfg.MQDriver, "instance", instanceID)
	}

	stateReader := grpcserver.NewGormStateReader(store, grpcserver.NewGormAccountEligibility(store))

	// 唯一的 HTTP surface：租户准入与 Cookie 安全策略只在这里装配一次，
	// 所有端点模块共享同一份请求级策略。
	// 设备事实在请求入口注入一次：所有端点的 handler 及其下游 completion
	// 读到同一份 IP/UA，避免各入口各自注入、部分路径在 completion 内部读到零值。
	surface := httpsurface.New(httpsurface.Deps{
		Admission: admission, SecureCookie: cfg.CookieSecure, PagesBaseURL: cfg.PagesBaseURL,
		Before: []gin.HandlerFunc{handler.DeviceMiddleware()},
	})
	surface.Routes(
		httpsurface.Route{Method: http.MethodGet, Path: "/healthz", Tenant: httpsurface.TenantNone,
			Handler: gin.WrapF(httpmiddleware.HealthHandler())},
		httpsurface.Route{Method: http.MethodGet, Path: "/readyz", Tenant: httpsurface.TenantNone,
			Handler: gin.WrapF(httpmiddleware.ReadinessHandler(app.Ready))},
	)
	authRouter := handler.NewRouter(handler.RouterDeps{
		Surface: surface, Auth: authUC, Limiter: limiter,
		Issuer: cfg.Issuer, Auditor: auditor,
		Recovery: resetSvc, MFA: mfaManager,
		Subject:     handler.NewSubjectResolver(sessionStore, nil),
		SelfService: selfService,
		Challenges:  challengeStore, SessionIss: sessionIss, Terms: termsService,
	})
	bcNotifier := backchannel.New(rdb, keys)
	bcNotifier.BaseDelay = cfg.Backchannel
	dpopReplay, err := dpop.NewRedisReplay(rdb, 5*time.Minute)
	if err != nil {
		return nil, fmt.Errorf("start DPoP replay checker: %w", err)
	}
	dpopVerifier, err := dpop.NewVerifier(dpopReplay)
	if err != nil {
		return nil, fmt.Errorf("start DPoP verifier: %w", err)
	}
	authorization := authz.New(authz.Deps{
		Verifier: keys, States: stateReader, Admission: admission,
		Policies: policySnapshots, Platform: platformauth.New(store), DPoP: dpopVerifier,
	})
	authImpl := grpcserver.NewServer(grpcserver.ServerDeps{
		Verifier: keys, Sessions: sessionStore, States: stateReader,
		Admission: admission, Revocation: credRevocation,
		Policies: policySnapshots, Authorization: authorization,
		Lockouts: lockouts, LockoutUsers: userStore, Recovery: resetSvc,
	})
	sessionClients := sso.NewRedisClientIndex(rdb)
	logoutCoordinator := sessionlogout.New(sessionlogout.Deps{Sessions: sessionStore, Revocation: credRevocation, Clients: clients, SessionClients: sessionClients, Notifier: bcNotifier})
	oauth := oauthauthorization.New(oauthauthorization.Deps{
		Flow:           flow,
		Clients:        clients,
		Admission:      admission,
		Completion:     authUC.Completion(),
		Sessions:       sessionStore,
		Transactions:   transactions,
		SessionClients: sessionClients,
		Consents:       consents,
		Pushed:         pushedRequests,
		Permissions:    policySnapshots,
		ConsentBase:    cfg.PagesBaseURL,
	})
	identityResolver := identity.New(identity.Deps{Verifier: oidcUserinfoVerifier{keys: keys}, States: stateReader, Admission: admission})
	accounts := handler.NewAccountRouter(handler.AccountRouterDeps{
		Surface:    surface,
		Auth:       authUC,
		Issuer:     cfg.Issuer,
		Limiter:    limiter,
		Auditor:    auditor,
		Sessions:   sessionStore,
		SessionIss: sessionIss,
		Logout:     logoutCoordinator,
		Clients:    clients,
		Consents:   consents,
		Identity:   identityResolver,
		Subject:    handler.NewSubjectResolver(sessionStore, keys),
		Recovery:   resetSvc,
		Terms:      termsService,
		GDPR:       gdprService,
	})
	oidcRouter := handler.NewOIDCRouter(handler.OIDCRouterDeps{
		Surface:       surface,
		Flow:          flow,
		Keys:          keys,
		Clients:       clients,
		Issuer:        cfg.Issuer,
		Logout:        logoutCoordinator,
		Limiter:       limiter,
		Authorization: authorization,
		Identity:      identityResolver,
		OAuth:         oauth,
		Accounts:      accounts,
		DPoPVerify:    dpopVerifier,
	})

	bcCtx, bcCancel := context.WithCancel(context.Background())
	// 先取消，再等待派发协程收尾：Stop 会中断在途投递并把作业留给租约重投。
	app.closers = append(app.closers, bcCancel)
	if err := bcNotifier.Run(bcCtx); err != nil {
		return nil, fmt.Errorf("start back-channel dispatcher: %w", err)
	}
	app.closers = append(app.closers, bcNotifier.Stop)

	captchaRouter := handler.NewCaptchaRouter(captchaGate, admission, limiter)
	// 邮件渲染只用租户品牌；公开登录页走 resolver，在服务端叠加应用覆盖。
	brandResolver, err := brandresolve.New(brandReader, handler.NewAppBrandSource(store))
	if err != nil {
		return nil, fmt.Errorf("configure brand resolver: %w", err)
	}
	publicRouter := handler.NewPublicRouter(admission, brandResolver,
		tenantresolver.New(tenantresolver.NewGormStore(store)))

	var webAuthnRouter *handler.WebAuthnRouter
	if waManager != nil {
		webAuthnRouter = handler.NewWebAuthnRouter(handler.WebAuthnRouterDeps{
			Surface: surface, Manager: waManager, Sessions: sessionStore,
			SessionIss: sessionIss, SelfService: selfService,
			Keys: keys, Completion: authUC.Completion().WithAuditor(auditor),
			Terms:  termsService,
			Issuer: cfg.Issuer, Limiter: limiter,
		})
	}

	var fedRouter *handler.FederationRouter
	var samlKey *rsa.PrivateKey
	var samlCert *x509.Certificate
	if (cfg.SAMLCertFile == "") != (cfg.SAMLKeyFile == "") {
		return nil, fmt.Errorf("configure SAML SP: SAML_SP_CERT_FILE and SAML_SP_KEY_FILE must be set together")
	}
	if cfg.SAMLCertFile != "" {
		samlKey, samlCert, err = federation.LoadSAMLKeyPair(cfg.SAMLCertFile, cfg.SAMLKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load SAML SP key pair: %w", err)
		}
	}
	if samlProvider, err := federation.NewSAMLProvider(samlKey, samlCert); err != nil {
		logger.Error("init saml provider failed", "error", err)
	} else {
		// 生产 SAML SP 启用跨副本重放保护：Assertion / LogoutRequest ID 在有效窗口内
		// 只能被接受一次；Redis 不可用时库按验签失败拒绝消息（fail-closed）。
		samlProvider.SetReplayCache(federation.NewRedisReplayCache(rdb))
		fedService := federation.NewService(
			federation.NewGormProviderStore(store), federation.NewRedisStateStore(rdb),
			federation.NewGormUserResolver(store), sessionIss, cfg.Issuer, samlProvider, authUC.Completion().WithAuditor(auditor),
			federation.WithSLORevocation(credRevocation),
			federation.WithPagesBaseURL(cfg.PagesBaseURL))
		fedRouter = handler.NewFederationRouter(handler.FederationRouterDeps{
			Surface: surface, Service: fedService,
			Subjects: handler.NewSubjectResolver(sessionStore, keys), Limiter: limiter,
			Sessions: sessionStore,
			Logout:   logoutCoordinator,
		})
	}

	router := handler.NewCombinedRouter(handler.CombinedRouterDeps{
		Surface: surface, Auth: authRouter, OIDC: oidcRouter,
		Captcha: captchaRouter, Public: publicRouter,
		WebAuthn: webAuthnRouter, Federation: fedRouter,
	})

	app.httpSrv = &http.Server{
		Addr: cfg.Addr, Handler: httpmiddleware.CORS(httpmiddleware.CORSFromEnv())(router),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
	}

	grpcListener, err := net.Listen("tcp", cfg.GRPCAddr)
	if err != nil {
		return nil, fmt.Errorf("listen grpc: %w", err)
	}
	app.grpcListener = grpcListener
	app.closers = append(app.closers, func() { _ = grpcListener.Close() })
	creds, err := grpcserver.ServerCredentials(cfg.GRPCCertFile, cfg.GRPCKeyFile, cfg.GRPCClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("configure grpc credentials: %w", err)
	}
	// 管理面客户端每 30s 发一次空闲 ping；服务端必须显式放宽默认 5 分钟的
	// enforcement policy，否则长连接会被 too_many_pings 断开。
	grpcSrv := grpc.NewServer(grpc.Creds(creds),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime: 30 * time.Second, PermitWithoutStream: true,
		}))
	authpb.RegisterAuthServiceServer(grpcSrv, authImpl)
	healthSrv := health.NewServer()
	healthpb.RegisterHealthServer(grpcSrv, healthSrv)
	// 空服务名与业务服务名指向不同状态条目；管理面按 "iam.auth.v1.AuthService"
	// 探活，只登记 "" 会让它的健康检查永远拿到 NOT_FOUND。
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthSrv.SetServingStatus(authpb.AuthService_ServiceDesc.ServiceName, healthpb.HealthCheckResponse_SERVING)
	app.grpcSrv, app.health = grpcSrv, healthSrv
	ok = true
	app.ready.Store(true)
	return app, nil
}

// newMailer 构造生产邮件发送器。SMTP_HOST 为空时才退回 DiscardMailer；
// 一旦配置了 SMTP 但客户端参数非法，启动必须失败，不能静默降级为丢弃邮件。
func newMailer(cfg Config) (mail.Mailer, error) {
	if cfg.SMTPHost == "" {
		return mail.DiscardMailer{}, nil
	}
	sm, err := mail.NewSMTPMailer(mail.Config{
		Host: cfg.SMTPHost, Port: cfg.SMTPPort,
		Username: cfg.SMTPUser, Password: cfg.SMTPPassword,
		From: cfg.SMTPFrom, FromName: cfg.SMTPFromName, UseTLS: cfg.SMTPUseTLS,
	})
	if err != nil {
		return nil, fmt.Errorf("configure mailer: %w", err)
	}
	return sm, nil
}

// admissionChallengePolicy 把已准入的租户配置投影成 MFA 挑战策略。
//
// 错误原样上抛（403/503），绝不降级为默认策略：一次配置读取故障
// 不该静默放宽租户的失败上限或 TTL。admission 是请求级 memoized 的，
// 同一次请求内的重复 Admit 不会重复查库。
type admissionChallengePolicy struct {
	admission tenantadmission.TenantAdmission
}

func (a admissionChallengePolicy) ChallengePolicy(ctx context.Context, tenantID string) (mfachallenge.Policy, error) {
	adm, err := a.admission.Admit(ctx, tenantID)
	if err != nil {
		return mfachallenge.Policy{}, err
	}
	login := adm.Config().Login
	return mfachallenge.Policy{
		TTL:         time.Duration(login.MFAChallengeTTLSeconds) * time.Second,
		MaxAttempts: login.MFAChallengeMaxAttempts,
	}, nil
}

type oidcUserinfoVerifier struct{ keys *oidc.KeyManager }

func (v oidcUserinfoVerifier) VerifyToken(ctx context.Context, token string) (oidc.TokenClaims, error) {
	return v.keys.VerifyAccessToken(ctx, token, oidc.UserinfoAudience)
}
