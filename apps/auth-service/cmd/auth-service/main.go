// Command auth-service 是认证授权热路径服务。
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/iam-platform/iam/packages/go/platform/platformauth"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/backchannel"
	"github.com/iam-platform/iam/apps/auth-service/internal/captcha"
	authcred "github.com/iam-platform/iam/apps/auth-service/internal/credentialrevocation"
	"github.com/iam-platform/iam/apps/auth-service/internal/federation"
	"github.com/iam-platform/iam/apps/auth-service/internal/grpcserver"
	"github.com/iam-platform/iam/apps/auth-service/internal/handler"
	"github.com/iam-platform/iam/apps/auth-service/internal/lockout"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfa"
	"github.com/iam-platform/iam/apps/auth-service/internal/mfachallenge"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/onetime"
	"github.com/iam-platform/iam/apps/auth-service/internal/passwordreset"
	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/apps/auth-service/internal/ratelimit"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/apps/auth-service/internal/usecase"
	"github.com/iam-platform/iam/apps/auth-service/internal/webauthn"
	"github.com/iam-platform/iam/packages/go/notify"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"github.com/redis/go-redis/v9"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	// 外部 HTTPS 策略必须在启动期解析：配置错误直接退出，不把不安全的 Cookie
	// 属性带给生产请求。TRUSTED_PROXIES 只匹配直接对端，不读取客户端 X-Forwarded-For。
	cookiePolicy, err := httpmiddleware.SecureCookiePolicyFromEnv()
	if err != nil {
		logger.Error("invalid external HTTPS policy", "error", err)
		os.Exit(1)
	}
	cookieSecure := cookiePolicy.Secure

	addr := env("AUTH_ADDR", ":8080")
	dbDriver := env("DB_DRIVER", "postgres")
	dbDSN := env("DB_DSN", "postgres://iam:iam_dev@localhost:5432/iam?sslmode=disable")

	gdb, err := db.Open(dbDriver, dbDSN)
	if err != nil {
		logger.Error("open database failed", "error", err)
		os.Exit(1)
	}
	sqlDB, _ := gdb.DB()
	defer sqlDB.Close()

	store := db.New(gdb)
	userStore := usecase.NewGormUserStore(store)

	// REDIS_URL 支持带密码与 TLS 的 rediss:// 连接串；未设置时保留开发用 REDIS_ADDR。
	redisOptions, err := redisOptionsFromEnv()
	if err != nil {
		logger.Error("invalid REDIS_URL", "error", err)
		os.Exit(1)
	}
	rdb := redis.NewClient(redisOptions)
	defer rdb.Close()
	captchas := captcha.NewRedisStore(rdb)
	lockStore := lockout.NewRedisStore(rdb, 24*time.Hour)
	// 租户准入深模块：地域判定 + version 对账 + 30s TTL + fail-closed 全部收在一处。
	// 它是全进程唯一的准入实例：四条认证链路、captcha/public 只读路由与 gRPC 共用。
	// 必须先于任何消费者构造——消费者不接受 nil 准入（装配错误启动期 panic）。
	// 请求级 memo 包装：同一请求内多次 Admit（authorize 账密分支三处）复用
	// 首次结果，避免重复 LoadVersion；不改变 fail-closed 语义或地域判定。
	admission := tenantadmission.NewRequestMemoized(
		tenantadmission.NewService(tenantadmission.NewGormTenantSource(store), os.Getenv("AUTH_REGION"), 0))
	lockouts := lockout.NewService(lockStore, lockout.DefaultPolicy())
	authUC := usecase.NewAuthUsecase(userStore, userStore, captchas, lockouts, admission)
	// 点选验证码：登录请求携带坐标时由服务端口径统一校验。
	authUC.SetBehaviorVerifier(captcha.NewBehaviorGenerator(captchas, captcha.DefaultTTL))

	// 撤销状态存 Redis：jti 单点撤销 + sid/user 级撤销时间点，多实例共享。
	revocations := oidc.NewRedisRevocationStore(rdb)
	credentialStates := credentialstate.New(store)
	sessionStore := sso.NewVersionedStore(sso.NewRedisStore(rdb), credentialStates)
	// 会话签发深模块：准入 + SSO 开关 + TTL + Cookie 属性 + 失败语义的唯一实现。
	// 五个登录入口共用同一个实例；构造失败即启动失败，不存在「未注入则放行」的降级路径。
	sessionIss, err := sessionissue.New(admission, sessionStore)
	if err != nil {
		logger.Error("init session issuance failed", "error", err)
		os.Exit(1)
	}
	// C3：调用方只声明 Scope，顺序/失败策略/跨服务语义由 platform 深模块持有。
	credRevocation := platformcred.New(
		authcred.NewRedisSink(revocations, sessionStore, credentialStates), nil, oidc.DefaultRevocationTTL)

	// OIDC Provider：JWT 密钥环 + 授权码流程。授权码与 refresh token 生产均走 Redis backend。
	issuer := env("AUTH_ISSUER", "http://localhost"+addr)
	keys := oidc.NewVersionedKeyManager(issuer, credentialStates)
	// 签名密钥从 DB 加载（多实例共享同一把 active key），缺失时才生成并持久化。
	// 这是 auth-service 水平扩展的前提：各副本签发/验签必须使用相同密钥。
	keyStore := oidc.NewGormKeyStore(store)
	generated, err := oidc.EnsureActiveKey(context.Background(), keys, keyStore)
	if err != nil {
		logger.Error("ensure active signing key failed", "error", err)
		os.Exit(1)
	}
	if generated {
		logger.Info("generated and persisted initial signing key", "kid", mustCurrentKid(keys))
	}
	one := onetime.New(onetime.NewRedisBackend(rdb), onetime.DefaultMaxAttempts)
	// 关闭 SSO 的租户不建立可复用会话，而是交付只服务本次授权的一次性事务（P1-06）。
	// 与授权码/刷新共用同一 onetime 实现，但 key 前缀与 TTL 各自独立。
	sessionIss.SetTransactions(authtxn.New(one))
	// 企业定制 claims 与准入判定共用同一条 seam：签发前必须先准入。
	refreshStore := oidc.NewVersionedRefreshStore(one, credRevocation, revocations, credentialStates)
	// 刷新提交与同次结果回取必须跨副本共享；未注入时 store 会退化为进程内后端。
	refreshStore.SetCommitBackend(oidc.NewRedisCommitBackend(rdb))
	flow := oidc.NewFlow(oidc.NewCodeStore(one), refreshStore, keys, admission)
	keys.SetRevocationStore(revocations)

	// 敏感端点限流：计数器存 Redis（多实例共享），阈值可经 env 覆盖。
	limits := map[string]ratelimit.Policy{}
	for scope, policy := range ratelimit.DefaultPolicies {
		limits[scope] = policy
	}
	limits["login"] = ratelimit.Policy{Limit: ratelimit.EnvInt("RATE_LIMIT_LOGIN", 10), Window: time.Minute}
	limits["token"] = ratelimit.Policy{Limit: ratelimit.EnvInt("RATE_LIMIT_TOKEN", 60), Window: time.Minute}
	limiter := ratelimit.New(rdb, limits)
	// 限流器作为构造必需依赖，在 routes() 注册前捕获，避免 SetLimiter 太晚导致 no-op。
	authRouter := handler.NewRouter(authUC, captcha.NewGenerator(), captchas, limiter)
	authRouter.SetSecureCookiePolicy(cookieSecure)
	authRouter.SetIssuer(issuer)
	// F1: login facts are written to the same durable outbox as business UoW
	// events. A broker outage cannot lose an already committed audit fact.
	auditor := notify.NewAuditor(outbox.NewWriter(store))
	authRouter.SetAuditor(auditor)
	// needs_mfa：登录阶段待完成事务存 Redis（与 SSO Session / 授权码共用同一实例）。
	// setter 注入保持 NewAuthUsecase / NewRouter 签名不变；生产必须显式注入，禁止退回内存。
	challengeStore := mfachallenge.NewRedisStore(rdb)
	authUC.SetChallengeStore(challengeStore)
	// 因子可用性来自权威存储：决定「还差哪个因子」还是「必须先受限绑定」。
	// 未注入会让只有 Passkey 的用户被要求不存在的 TOTP（P1-07/N12）。
	authUC.SetFactorReader(authn.NewGormFactorReader(store))
	authRouter.SetMFAChallengeLogin(challengeStore, sessionIss)
	clients := handler.NewGormClientReader(store)
	keys.SetAccessPolicy(env("AUTH_RESOURCE_AUDIENCE", oidc.AdminAudience), clients)
	oidcRouter := handler.NewOIDCRouter(flow, keys, clients, authUC, issuer, admission, limiter)
	oidcRouter.SetSecureCookiePolicy(cookieSecure)
	oidcRouter.SetAuditor(auditor)
	oidcRouter.SetRevocations(revocations)
	oidcRouter.SetRevocation(credRevocation)
	// SSO：中央 Session 存 Redis，启用与否由租户 AuthPolicy.SSOEnabled 控制。
	// 租户策略由 sessionissue 与 ssoConfig 经同一条准入 seam 读取，不再有配置源参数。
	oidcRouter.SetSSO(sessionStore, sessionIss)
	// E2: Back-Channel 通知只发给本次会话使用过且已登记的 RP；签名与重试由深模块持有。
	oidcRouter.SetSessionClients(sso.NewRedisClientIndex(rdb))
	bcNotifier := backchannel.New(rdb, keys)
	if parsed, err := strconv.Atoi(env("BACKCHANNEL_RETRY_BASE_MS", "1000")); err == nil && parsed > 0 {
		bcNotifier.BaseDelay = time.Duration(parsed) * time.Millisecond
	}
	oidcRouter.SetBackchannel(bcNotifier)
	bcCtx, bcCancel := context.WithCancel(context.Background())
	defer bcCancel()
	if err := bcNotifier.Run(bcCtx); err != nil {
		logger.Error("start back-channel dispatcher failed", "error", err)
		os.Exit(1)
	}

	// 邮件发送器：未配置 SMTP 时退化为 NoopMailer，本地开发与测试无需外部依赖。
	var mailer mail.Mailer = &mail.NoopMailer{}
	if smtpHost := os.Getenv("SMTP_HOST"); smtpHost != "" {
		smtpPort, _ := strconv.Atoi(env("SMTP_PORT", "587"))
		if sm, err := mail.NewSMTPMailer(mail.Config{
			Host: smtpHost, Port: smtpPort,
			Username: os.Getenv("SMTP_USER"), Password: os.Getenv("SMTP_PASSWORD"),
			From: env("SMTP_FROM", "noreply@localhost"), FromName: "IAM",
			UseTLS: os.Getenv("SMTP_TLS") == "true",
		}); err != nil {
			logger.Warn("configure mailer failed", "error", err)
		} else {
			mailer = sm
		}
	}
	// 找回密码：一次性令牌（Redis）+ 邮件 + 改密前撤销 token/session（revoke-before-write）。
	resetSvc := passwordreset.NewService(userStore, userStore, passwordreset.NewRedisStore(rdb),
		mailer, admission, credRevocation, os.Getenv("PAGES_BASE_URL"))
	authRouter.SetPasswordReset(resetSvc)
	// MFA 长期凭据必须加密持久化，缺少密钥是启动装配错误。
	mfaKey, keyErr := base64.StdEncoding.DecodeString(os.Getenv("MFA_ENCRYPTION_KEY"))
	if keyErr != nil || len(mfaKey) != 32 {
		logger.Error("MFA_ENCRYPTION_KEY must encode 32 bytes")
		os.Exit(1)
	}
	mfaStore, err := mfa.NewGormSecretStore(store, mfaKey)
	if err != nil {
		logger.Error("init MFA store failed", "error", err)
		os.Exit(1)
	}
	mfaManager := mfa.NewManager(issuer, mfaStore)
	authRouter.SetMFA(mfaManager, handler.NewMFASubject(sessionStore))

	// 双模式验证码：租户 AuthPolicy.CaptchaMode 决定默认模式（image/behavior）。
	captchaRouter := handler.NewCaptchaRouter(captchas, admission)
	router := handler.NewCombinedRouter(authRouter, oidcRouter, captchaRouter)
	publicRouter := handler.NewPublicRouter(admission, store)
	router.SetPublic(publicRouter)
	// WebAuthn：RP 默认取 AUTH_ISSUER 的 host/origin，可由 WEBAUTHN_* 覆盖。
	if waCfg, err := webauthn.ConfigFromIssuer(issuer); err == nil {
		manager, err := webauthn.NewManager(waCfg, webauthn.NewGormUserStore(store),
			webauthn.NewGormCredentialStore(store), webauthn.NewRedisSessionStore(rdb))
		if err != nil {
			logger.Error("init webauthn failed", "error", err)
		} else {
			webAuthnRouter := handler.NewWebAuthnRouter(manager, sessionStore, sessionIss)
			webAuthnRouter.SetSecureCookiePolicy(cookieSecure)
			// Passkey 登录与账密登录共用同一完成判定：仅 UP 的断言不构成 MFA。
			webAuthnRouter.SetAuthentication(authUC, challengeStore)
			webAuthnRouter.SetIssuer(issuer)
			router.SetWebAuthn(webAuthnRouter)
		}
	} else {
		logger.Warn("webauthn disabled", "error", err)
	}
	// 外部 IdP 联邦：OIDC 社交登录 / SAML SP / CAS / LDAP，配置存于 identity_providers 表。
	var samlKey *rsa.PrivateKey
	var samlCert *x509.Certificate
	certFile, keyFile := os.Getenv("SAML_SP_CERT_FILE"), os.Getenv("SAML_SP_KEY_FILE")
	if certFile != "" && keyFile != "" {
		samlKey, samlCert, err = federation.LoadSAMLKeyPair(certFile, keyFile)
		if err != nil {
			logger.Error("load SAML SP key failed", "error", err)
			os.Exit(1)
		}
	}
	if samlProvider, err := federation.NewSAMLProvider(samlKey, samlCert); err != nil {
		logger.Error("init saml provider failed", "error", err)
	} else {
		fedService := federation.NewService(
			federation.NewGormProviderStore(store), federation.NewRedisStateStore(rdb),
			federation.NewGormUserResolver(store), sessionIss, issuer, samlProvider)
		fedService.SetSecureCookiePolicy(cookieSecure)
		fedRouter := handler.NewFederationRouter(fedService)
		// 自助绑定只接受已验证的 SSO 会话；主体解析与登出共用同一个 seam。
		fedRouter.SetSubjects(handler.NewSubjectResolver(sessionStore, keys))
		router.SetFederation(fedRouter)
	}
	srv := &http.Server{
		Addr: addr, Handler: httpmiddleware.CORS(httpmiddleware.CORSFromEnv())(router),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
	}

	// gRPC 与 HTTP 并存，共享同一 DB / Redis / 密钥环。供 admin-apiserver 做权威校验。
	grpcAddr := grpcListenAddr()
	grpcListener, err := net.Listen("tcp", grpcAddr)
	if err != nil {
		logger.Error("listen grpc failed", "error", err, "addr", grpcAddr)
		os.Exit(1)
	}
	creds, err := grpcserver.ServerCredentials(
		os.Getenv("AUTH_GRPC_TLS_CERT_FILE"),
		os.Getenv("AUTH_GRPC_TLS_KEY_FILE"),
		os.Getenv("AUTH_GRPC_TLS_CLIENT_CA_FILE"))
	if err != nil {
		logger.Error("configure grpc credentials failed", "error", err)
		os.Exit(1)
	}
	// 角色快照：ValidateToken 的角色判定从 DB 直读切到进程内快照（ARCHITECTURE §6.3）。
	// 用户启用状态仍走 GormStateReader 的 DB 直读，保留「停用立即生效」。
	ttlSeconds := 30
	if parsed, perr := strconv.Atoi(env("POLICY_CACHE_TTL_SECONDS", "30")); perr == nil && parsed > 0 {
		ttlSeconds = parsed
	}
	policyTTL := time.Duration(ttlSeconds) * time.Second
	policySnapshots := policysnapshot.NewWithStore(policysnapshot.NewGormSource(store), policyTTL)
	// 启动预热减少首请求延迟；每次授权校验主库版本，定时对账仅加速重载。
	versionSource := policysnapshot.NewGormVersionSource(store)
	reconcileSeconds := 300
	if parsed, perr := strconv.Atoi(env("POLICY_RECONCILE_SECONDS", "300")); perr == nil && parsed > 0 {
		reconcileSeconds = parsed
	}
	reconciler := policysnapshot.NewReconciler(policySnapshots, versionSource, time.Duration(reconcileSeconds)*time.Second)
	bootstrapCtx, bootstrapCancel := context.WithTimeout(context.Background(), 30*time.Second)
	knownTenants, err := versionSource.ListTenants(bootstrapCtx)
	if err != nil {
		logger.Error("list tenants for policy warmup failed", "error", err)
		bootstrapCancel()
		os.Exit(1)
	}
	if err := policySnapshots.WarmUp(bootstrapCtx, knownTenants); err != nil {
		logger.Error("policy snapshot warmup failed", "error", err)
		bootstrapCancel()
		os.Exit(1)
	}
	if err := reconciler.RecordLoaded(bootstrapCtx, knownTenants); err != nil {
		logger.Error("record policy versions failed", "error", err)
		bootstrapCancel()
		os.Exit(1)
	}
	bootstrapCancel()
	logger.Info("policy snapshots warmed", "tenants", len(knownTenants))
	// MQ policy.changed 主动失效：role_bindings / 权限 / 组织变更经 admin 广播，
	// MQ/TTL/对账仅加速重载；主库版本保证消息丢失不延长已收回权限。
	mqDriver := env("MQ_DRIVER", "memory")
	queue, err := mq.Open(mqDriver)
	if err != nil {
		logger.Error("open queue failed", "driver", mqDriver, "error", err)
		os.Exit(1)
	}
	defer queue.Close()
	subCtx, subCancel := context.WithCancel(context.Background())
	defer subCancel()
	reconciler.Start(subCtx)
	instanceID := env("AUTH_INSTANCE_ID", "")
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
		// 按消息 version 短路：本地已加载更新版本则不重复重载。
		return reconciler.HandlePolicyEvent(eventCtx, ev)
	}
	// F1: each live auth replica gets its own transient hint queue; a shared
	// work-queue group would let one replica consume an invalidation meant for all.
	if hints, ok := queue.(mq.HintSubscriber); ok {
		err = hints.SubscribeHint(subCtx, "policy", instanceID, onPolicy)
	} else {
		err = queue.Subscribe(subCtx, "policy", instanceID, onPolicy)
	}
	if err != nil {
		logger.Warn("subscribe policy events failed", "error", err)
	} else {
		logger.Info("policy hints subscribed", "driver", mqDriver, "instance", instanceID)
	}

	grpcSrv := grpc.NewServer(grpc.Creds(creds))
	// 与 HTTP 链路共享同一个 Service 实例：准入不再可选，pv 也只有一个来源。
	authImpl := grpcserver.NewServer(keys, sessionStore, grpcserver.NewGormStateReader(store), admission, revocations)
	authImpl.SetCredentialBumper(credentialStates)
	authImpl.SetPolicyChecker(policySnapshots)
	authImpl.SetPlatformChecker(platformauth.New(store))
	// HTTP introspect 与 gRPC Authorize 共用同一决策器（同一份逻辑，避免结论分叉）。
	oidcRouter.SetIntrospector(authImpl)
	// 管理员解锁走同一把锁：清 userID key + 全部 identifier key，与登录侧共用 Service。
	authImpl.SetLockout(lockouts, userStore)
	authpb.RegisterAuthServiceServer(grpcSrv, authImpl)
	healthSrv := health.NewServer()
	healthpb.RegisterHealthServer(grpcSrv, healthSrv)
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)

	go func() {
		logger.Info("auth-service started", "version", version, "addr", addr, "grpc_addr", grpcAddr, "db_driver", dbDriver)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server failed", "error", err)
			os.Exit(1)
		}
	}()
	go func() {
		if err := grpcSrv.Serve(grpcListener); err != nil {
			logger.Error("grpc server failed", "error", err)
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
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	grpcSrv.GracefulStop()
	logger.Info("auth-service stopped")
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// grpcListenAddr 是 auth-service 自己的 gRPC 监听地址，与调用方拨号目标分离。
func grpcListenAddr() string {
	return env("AUTH_GRPC_LISTEN_ADDR", ":18090")
}

func mustCurrentKid(keys *oidc.KeyManager) string {
	kid, _, err := keys.CurrentKey()
	if err != nil {
		return "unknown"
	}
	return kid
}

// redisOptionsFromEnv 让部署配置真正到达 Redis 客户端：rediss:// 自动启用 TLS，
// URL 中的用户名/密码由 go-redis 解析；非法 URL 在启动期失败，不静默换回内存存储。
func redisOptionsFromEnv() (*redis.Options, error) {
	if raw := strings.TrimSpace(os.Getenv("REDIS_URL")); raw != "" {
		return redis.ParseURL(raw)
	}
	return &redis.Options{Addr: env("REDIS_ADDR", "localhost:6379")}, nil
}
