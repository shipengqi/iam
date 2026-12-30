// Package deploycontract is the single owner of deployment wiring facts:
// which environment keys the deployment injects, where they are injected,
// and the shape of the OIDC client registration rows written by the ECS
// bootstrap. Runtime value types, parser defaults, and per-process Config
// structs belong to the processes (C3); this package deliberately does not
// duplicate them. A "default" here is only the example/deployment value used
// when rendering an artifact — never a runtime fallback.
package deploycontract

// Kind classifies where a key is consumed. It is a deployment fact, not a
// value type: int/bool/string parsing is owned by the consuming process.
type Kind string

const (
	KindBackend  Kind = "backend"  // read by a Go process at runtime
	KindFrontend Kind = "frontend" // rendered into /config.json or nginx templates
	KindBuild    Kind = "build"    // Vite build-time variable
	KindInternal Kind = "internal" // CLI/test-only key, never injected by deploy artifacts
)

// Target identifies a deployment artifact that injects a key. The manifest
// declares targets so validation can compare exact key sets per artifact and
// the generator can render each adapter from the same declaration.
type Target string

const (
	TargetHelmConfigMap Target = "helm-configmap"
	TargetHelmSecret    Target = "helm-secret"
	TargetHelmFrontend  Target = "helm-frontend" // pages/console Deployment env
	TargetECSRuntime    Target = "ecs-runtime"   // deploy.sh -> runtime.env
	TargetECSFrontend   Target = "ecs-frontend"  // deploy.sh -> frontend.env
	TargetDockerPages   Target = "docker-pages"  // Dockerfile.pages ENV/envsubst
	TargetDockerConsole Target = "docker-console"
	TargetEnvPrivate    Target = "env-private" // configs/private.env.example
	TargetEnvSaaS       Target = "env-saas"    // configs/saas.env.example
	TargetEnvLocal      Target = "env-local"   // configs/.env.local.example
)

// EnvKey is one deployment-managed environment key.
type EnvKey struct {
	Name      string
	Kind      Kind
	Consumers []string // deployment consumers; "deployment" means no process reads it
	Secret    bool
	Targets   []Target
	// Default is the deployment example value used when rendering artifacts.
	Default string
	// HelmValue is the camelCase key under values.yaml config: or secrets:.
	HelmValue string
	// HelmDefault overrides Default for values.yaml when in-cluster service
	// names differ from local/example hosts. Ignored unless HelmDefaultSet.
	HelmDefault    string
	HelmDefaultSet bool
	// HelmExpr, when set, replaces ".Values.config.<HelmValue>" in configmap.yaml.
	HelmExpr string
	// ProfileOverrides holds profile-specific example values (private/saas).
	ProfileOverrides map[string]string
	// ECSTemplate is the shell fragment used in a deploy.sh heredoc. An empty
	// value renders `KEY=`; "$VAR" renders a variable reference.
	ECSTemplate string
	// ECSClear means deploy.sh strips the inherited value but does not re-add
	// it (used to clear REDIS_URL so REDIS_ADDR wins).
	ECSClear bool
	// Note is a short explanation carried into generated env examples.
	Note string
}

// ClientRegistration describes one OIDC client row written by the ECS
// bootstrap. It owns the registration shape so the inline SQL and the
// frontend config JSON are generated from one declaration.
type ClientRegistration struct {
	Key          string // stable id: "pages" / "console"
	IDSuffix     string // appended to the tenant id to form apps.id
	ClientIDVar  string // shell variable holding client_id
	BaseURLVar   string // shell variable holding the external base URL
	Name         string // human-readable apps.name
	RedirectPath string // path appended to the base URL
	Scopes       []string
	Audiences    []string
	UpsertName   bool // preserve the existing ON CONFLICT semantics per client
	// Builtin marks deployment-owned clients that management cannot delete or disable.
	Builtin    bool
	JSONFields []JSONField
}

// JSONField is one field of the rendered frontend /config.json.
type JSONField struct {
	JSONName string
	EnvVar   string
}

// RegistrationColumns is the apps column set used by the deployment INSERT.
// It is intentionally a subset of the columns that exist after migrations
// 000001/000019/000021; the contract test enforces that subset relation.
var RegistrationColumns = []string{
	"id", "tenant_id", "client_id", "name", "redirect_uris", "grant_types",
	"allowed_origins", "status", "client_type", "token_endpoint_auth_method",
	"scopes", "resource_audiences", "post_logout_redirect_uris", "is_builtin",
}

// RegistrationUpsertColumns are updated on (tenant_id, client_id) conflict.
// status and updated_at are always refreshed by the generated statement.
var RegistrationUpsertColumns = []string{
	"name", "redirect_uris", "grant_types", "client_type",
	"token_endpoint_auth_method", "scopes", "resource_audiences",
	"post_logout_redirect_uris", "is_builtin",
}

// Clients is the checked-in OIDC client registration declaration.
var Clients = []ClientRegistration{
	{
		Key:          "pages",
		IDSuffix:     "-pages-web",
		ClientIDVar:  "PAGES_CLIENT_ID",
		BaseURLVar:   "PAGES_URL",
		Name:         "IAM 测试登录页",
		RedirectPath: "/",
		Scopes:       []string{"openid", "profile"},
		Audiences:    []string{"iam-userinfo"},
		UpsertName:   true,
		Builtin:      true,
		JSONFields: []JSONField{
			{JSONName: "tenantID", EnvVar: "PAGES_TENANT_ID"},
			{JSONName: "issuer", EnvVar: "PAGES_ISSUER"},
			{JSONName: "clientID", EnvVar: "PAGES_CLIENT_ID"},
		},
	},
	{
		Key:          "console",
		IDSuffix:     "-console",
		ClientIDVar:  "CONSOLE_CLIENT_ID",
		BaseURLVar:   "CONSOLE_URL",
		Name:         "IAM 管理控制台",
		RedirectPath: "/",
		Scopes:       []string{"openid", "profile"},
		Audiences:    []string{"iam-userinfo", "iam-admin"},
		UpsertName:   false,
		Builtin:      true,
		JSONFields: []JSONField{
			{JSONName: "loginBase", EnvVar: "CONSOLE_LOGIN_BASE"},
			{JSONName: "authBase", EnvVar: "CONSOLE_AUTH_BASE"},
			{JSONName: "adminBase", EnvVar: "CONSOLE_ADMIN_BASE"},
			{JSONName: "tenant", EnvVar: "CONSOLE_TENANT"},
			{JSONName: "clientID", EnvVar: "CONSOLE_CLIENT_ID"},
		},
	},
}

// EnvKeys is the checked-in deployment env declaration. Order is not
// significant; generators sort by name for stable output.
var EnvKeys = []EnvKey{
	// Deployment-only profile facts (no Go process reads them).
	{Name: "DEPLOY_MODE", Kind: KindBackend, Consumers: []string{"deployment"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "private", HelmValue: "deployMode", ProfileOverrides: map[string]string{"private": "private", "saas": "saas"}, Note: "deployment profile label"},
	{Name: "APP_ENV", Kind: KindBackend, Consumers: []string{"deployment"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "prod", HelmValue: "appEnv", ProfileOverrides: map[string]string{"private": "prod", "saas": "dev"}, Note: "deployment environment label"},
	{Name: "ADMIN_INSTANCE_ID", Kind: KindBackend, Consumers: []string{"deployment"}, Targets: []Target{TargetHelmConfigMap}, Default: "iam-admin", HelmValue: "adminInstanceID"},
	{Name: "DEFAULT_SESSION_POLICY", Kind: KindBackend, Consumers: []string{"deployment"}, Targets: []Target{TargetEnvPrivate, TargetEnvSaaS}, Default: "multi"},

	// Infrastructure.
	{Name: "DB_DRIVER", Kind: KindBackend, Consumers: []string{"auth", "admin", "bootstrap"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "postgres", HelmValue: "dbDriver"},
	{Name: "DB_DSN", Kind: KindBackend, Consumers: []string{"auth", "admin", "bootstrap"}, Secret: true, Targets: []Target{TargetHelmSecret, TargetEnvPrivate, TargetEnvSaaS}, Default: "postgres://iam:CHANGE_ME@localhost:5432/iam?sslmode=require", HelmValue: "dbDSN", HelmDefault: "postgres://iam:CHANGE_ME@postgres:5432/iam?sslmode=require", HelmDefaultSet: true, ProfileOverrides: map[string]string{"saas": "postgres://iam:iam_dev@localhost:5432/iam?sslmode=require"}},
	{Name: "REDIS_ADDR", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "localhost:6379", HelmValue: "redisAddr", HelmDefault: "redis:6379", HelmDefaultSet: true, ECSTemplate: "$REDIS_HOST:6379"},
	{Name: "REDIS_URL", Kind: KindBackend, Consumers: []string{"auth"}, Secret: true, Targets: []Target{TargetHelmSecret, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "", HelmValue: "redisURL", ECSClear: true, Note: "rediss:// takes precedence over REDIS_ADDR; ECS clears it; Helm stores it in Secret because it may embed credentials"},
	{Name: "MQ_DRIVER", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "rabbitmq", HelmValue: "mqDriver"},
	{Name: "RABBITMQ_URL", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Secret: true, Targets: []Target{TargetHelmSecret, TargetEnvPrivate, TargetEnvSaaS}, Default: "amqp://guest:guest@localhost:5672/", HelmValue: "rabbitmqURL", HelmDefault: "amqp://guest:guest@rabbitmq:5672/", HelmDefaultSet: true, Note: "replaces the retired MQ_URL; Helm stores it in Secret because it embeds broker credentials"},
	{Name: "KAFKA_BROKERS", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "", HelmValue: "kafkaBrokers"},
	{Name: "KAFKA_TLS", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "false", HelmValue: "kafkaTLS"},
	{Name: "KAFKA_SASL_MECHANISM", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "", HelmValue: "kafkaSASLMechanism"},
	{Name: "KAFKA_USERNAME", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Secret: true, Targets: []Target{TargetHelmSecret, TargetEnvPrivate, TargetEnvSaaS}, Default: "", HelmValue: "kafkaUsername"},
	{Name: "KAFKA_PASSWORD", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Secret: true, Targets: []Target{TargetHelmSecret, TargetEnvPrivate, TargetEnvSaaS}, Default: "", HelmValue: "kafkaPassword"},

	// Service addresses and cross-service calls.
	{Name: "AUTH_ADDR", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: ":8080", HelmValue: "authAddr", HelmDefault: ":18080", HelmDefaultSet: true, ECSTemplate: ":8080"},
	{Name: "ADMIN_ADDR", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: ":8081", HelmValue: "adminAddr", HelmDefault: ":18081", HelmDefaultSet: true, ECSTemplate: ":8081"},
	{Name: "AUTH_ISSUER", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "https://auth.example.com", HelmValue: "authIssuer", ECSTemplate: "$PAGES_URL", ProfileOverrides: map[string]string{"private": "https://auth.corp.com", "saas": "https://auth.example.com"}},
	{Name: "AUTH_REGION", Kind: KindBackend, Consumers: []string{"auth", "bootstrap"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "cn-east", HelmValue: "authRegion", HelmDefault: "", HelmDefaultSet: true},
	{Name: "AUTH_GRPC_LISTEN_ADDR", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: ":18090", HelmValue: "authGRPCListenAddr", ECSTemplate: ":18090"},
	{Name: "AUTH_GRPC_TARGET", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "localhost:18090", HelmExpr: `printf "%s-auth:%v" (include "iam.fullname" .) .Values.auth.service.grpcPort | quote`, ECSTemplate: "auth-service:18090"},
	{Name: "AUTH_GRPC_TLS_CERT_FILE", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap}, Default: "", HelmValue: "authGRPSTLSCertFile", HelmExpr: `ternary "/etc/iam/grpc-tls/tls.crt" "" .Values.grpcTLS.enabled | quote`},
	{Name: "AUTH_GRPC_TLS_KEY_FILE", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap}, Default: "", HelmValue: "authGRPSTLSKeyFile", HelmExpr: `ternary "/etc/iam/grpc-tls/tls.key" "" .Values.grpcTLS.enabled | quote`},
	{Name: "AUTH_GRPC_TLS_CLIENT_CA_FILE", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap}, Default: "", HelmValue: "authGRPSTLSClientCAFile", HelmExpr: `ternary "/etc/iam/grpc-tls/ca.crt" "" .Values.grpcTLS.enabled | quote`},
	{Name: "ADMIN_AUTH_GRPC_TLS_CERT_FILE", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "", HelmValue: "adminAuthGRPSTLSCertFile", HelmExpr: `ternary "/etc/iam/grpc-tls/tls.crt" "" .Values.grpcTLS.enabled | quote`},
	{Name: "ADMIN_AUTH_GRPC_TLS_KEY_FILE", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "", HelmValue: "adminAuthGRPSTLSKeyFile", HelmExpr: `ternary "/etc/iam/grpc-tls/tls.key" "" .Values.grpcTLS.enabled | quote`},
	{Name: "ADMIN_AUTH_GRPC_TLS_CA_FILE", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "", HelmValue: "adminAuthGRPSTLSCAFile", HelmExpr: `ternary "/etc/iam/grpc-tls/ca.crt" "" .Values.grpcTLS.enabled | quote`},
	{Name: "ADMIN_AUTH_GRPC_TLS_SERVER_NAME", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "", HelmValue: "adminAuthGRPCTLServerName", HelmExpr: `ternary (default (printf "%s-auth" (include "iam.fullname" .)) .Values.config.adminAuthGRPCTLServerName) "" .Values.grpcTLS.enabled | quote`},
	{Name: "AUTH_GRPC_HEALTH_CHECK", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "false", HelmValue: "authGRPCHealthCheck"},
	{Name: "AUTH_GRPC_HEALTH_TIMEOUT_MS", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "1000", HelmValue: "authGRPCHealthTimeoutMS"},
	{Name: "AUTH_GRPC_RETRY_MAX", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "2", HelmValue: "authGRPCRetryMax"},
	{Name: "AUTH_GRPC_RETRY_BACKOFF_MS", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "50", HelmValue: "authGRPCRetryBackoffMS"},
	{Name: "AUTH_GRPC_CIRCUIT_FAILURE_THRESHOLD", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "5", HelmValue: "authGRPCCircuitFailureThreshold"},
	{Name: "AUTH_GRPC_CIRCUIT_COOLDOWN_MS", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "5000", HelmValue: "authGRPCCircuitCooldownMS"},

	// Auth policy.
	{Name: "AUTH_RESOURCE_AUDIENCE", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap}, Default: "iam-admin", HelmValue: "resourceAudience"},
	{Name: "POLICY_CACHE_TTL_SECONDS", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap}, Default: "30", HelmValue: "policyCacheTTLSeconds"},
	{Name: "POLICY_RECONCILE_SECONDS", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap}, Default: "300", HelmValue: "policyReconcileSeconds"},
	{Name: "RATE_LIMIT_LOGIN", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "10", HelmValue: "rateLimitLogin"},
	{Name: "RATE_LIMIT_TOKEN", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS}, Default: "60", HelmValue: "rateLimitToken"},
	{Name: "PASSWORD_LEAK_MODE", Kind: KindBackend, Consumers: []string{"auth", "admin"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "offline", HelmValue: "passwordLeakMode", Note: "offline uses the built-in dictionary; hibp requires HIBP_API_KEY and fails closed when the remote is unavailable"},
	{Name: "HIBP_API_KEY", Kind: KindBackend, Consumers: []string{"auth", "admin"}, Secret: true, Targets: []Target{TargetHelmSecret, TargetEnvPrivate, TargetEnvSaaS}, Default: "", HelmValue: "hibpAPIKey", HelmDefault: "REPLACE_WITH_HIBP_API_KEY", HelmDefaultSet: true},
	{Name: "HIBP_BASE_URL", Kind: KindBackend, Consumers: []string{"auth", "admin"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "https://api.pwnedpasswords.com", HelmValue: "hibpBaseURL"},
	{Name: "PASSWORD_LEAK_TIMEOUT_MS", Kind: KindBackend, Consumers: []string{"auth", "admin"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "2000", HelmValue: "passwordLeakTimeoutMS"},
	{Name: "PASSWORD_HASH_ALGORITHM", Kind: KindBackend, Consumers: []string{"auth", "admin", "bootstrap"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "bcrypt", HelmValue: "passwordHashAlgorithm", Note: "bcrypt uses SHA-256 prehash; argon2id stores parameters in the hash. Existing hashes verify under either algorithm."},
	{Name: "PASSWORD_HASH_BCRYPT_COST", Kind: KindBackend, Consumers: []string{"auth", "admin", "bootstrap"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "12", HelmValue: "passwordHashBcryptCost"},
	{Name: "PASSWORD_HASH_ARGON2_MEMORY_KIB", Kind: KindBackend, Consumers: []string{"auth", "admin", "bootstrap"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "65536", HelmValue: "passwordHashArgon2MemoryKiB"},
	{Name: "PASSWORD_HASH_ARGON2_TIME", Kind: KindBackend, Consumers: []string{"auth", "admin", "bootstrap"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "3", HelmValue: "passwordHashArgon2Time"},
	{Name: "PASSWORD_HASH_ARGON2_THREADS", Kind: KindBackend, Consumers: []string{"auth", "admin", "bootstrap"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "4", HelmValue: "passwordHashArgon2Threads"},
	{Name: "COOKIE_SECURE", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "auto", HelmValue: "cookieSecure", HelmDefault: "true", HelmDefaultSet: true, ECSTemplate: "true", ProfileOverrides: map[string]string{"private": "auto", "saas": "auto"}, Note: "true/false force a policy; auto uses TLS or trusted proxy, never a silent fallback"},
	{Name: "TRUSTED_PROXIES", Kind: KindBackend, Consumers: []string{"auth", "admin", "pages", "console"}, Targets: []Target{TargetHelmConfigMap, TargetHelmFrontend, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime, TargetECSFrontend, TargetDockerPages, TargetDockerConsole}, Default: "10.244.0.0/16", HelmValue: "trustedProxies", ECSTemplate: "$PROXY_SUBNET", Note: "comma-separated IP/CIDR of every reverse proxy hop (Ingress controller and pages/console pods); adjust to the cluster Pod CIDR. Empty makes Gin ignore X-Forwarded-For and collapse ClientIP to the direct proxy IP"},
	{Name: "CORS_ALLOWED_ORIGINS", Kind: KindBackend, Consumers: []string{"auth", "admin"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "", HelmValue: "corsAllowedOrigins", ECSTemplate: "$PAGES_URL,$CONSOLE_URL", ProfileOverrides: map[string]string{"private": "https://console.corp.com,https://pages.corp.com", "saas": "https://console.example.com,https://pages.example.com"}},
	{Name: "CORS_ALLOW_METHODS", Kind: KindBackend, Consumers: []string{"auth", "admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "GET,POST,PUT,PATCH,DELETE,OPTIONS", HelmValue: "corsAllowMethods"},
	{Name: "CORS_ALLOW_HEADERS", Kind: KindBackend, Consumers: []string{"auth", "admin"}, Targets: []Target{TargetHelmConfigMap}, Default: "Authorization,Content-Type,X-Tenant-ID,X-Org-ID,X-Resource-Owner,Idempotency-Key", HelmValue: "corsAllowHeaders"},
	{Name: "PAGES_BASE_URL", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "http://localhost:5173", HelmValue: "pagesBaseURL", HelmDefault: "https://pages.example.com", HelmDefaultSet: true, ECSTemplate: "$PAGES_URL", ProfileOverrides: map[string]string{"private": "https://pages.corp.com", "saas": "https://pages.example.com"}, Note: "single deployment-wide hosted-page base; placeholder hosts fail closed in pagelinks"},
	{Name: "WEBAUTHN_RP_ID", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "auth.example.com", HelmValue: "webauthnRPID", ECSTemplate: "$PAGES_HOST", ProfileOverrides: map[string]string{"private": "auth.corp.com"}},
	{Name: "WEBAUTHN_RP_ORIGINS", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap, TargetEnvPrivate, TargetEnvSaaS, TargetECSRuntime}, Default: "https://auth.example.com", HelmValue: "webauthnRPOrigins", ECSTemplate: "$PAGES_URL", ProfileOverrides: map[string]string{"private": "https://auth.corp.com"}},

	// Mail, webhooks, and secrets.
	{Name: "SMTP_HOST", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap}, Default: "", HelmValue: "smtpHost"},
	{Name: "SMTP_PORT", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap}, Default: "587", HelmValue: "smtpPort"},
	{Name: "SMTP_FROM", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap}, Default: "no-reply@iam.local", HelmValue: "smtpFrom"},
	{Name: "SMTP_FROM_NAME", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap}, Default: "IAM", HelmValue: "smtpFromName"},
	{Name: "MAIL_REQUIRED", Kind: KindBackend, Consumers: []string{"auth"}, Targets: []Target{TargetHelmConfigMap}, Default: "false", HelmValue: "mailRequired", Note: "true requires SMTP_HOST and PAGES_BASE_URL at startup; never silently degrades to NoopMailer"},
	{Name: "SMTP_TLS", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Targets: []Target{TargetHelmConfigMap}, Default: "false", HelmValue: "smtpTLS"},
	{Name: "SMTP_USER", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Secret: true, Targets: []Target{TargetHelmSecret}, Default: "", HelmValue: "smtpUser"},
	{Name: "SMTP_PASSWORD", Kind: KindBackend, Consumers: []string{"auth", "worker"}, Secret: true, Targets: []Target{TargetHelmSecret}, Default: "", HelmValue: "smtpPassword"},
	{Name: "WEBHOOK_ATTEMPTS", Kind: KindBackend, Consumers: []string{"worker"}, Targets: []Target{TargetHelmConfigMap}, Default: "3", HelmValue: "webhookAttempts"},
	{Name: "WEBHOOK_BACKOFF_MS", Kind: KindBackend, Consumers: []string{"worker"}, Targets: []Target{TargetHelmConfigMap}, Default: "200", HelmValue: "webhookBackoffMS"},
	{Name: "MFA_ENCRYPTION_KEY", Kind: KindBackend, Consumers: []string{"auth"}, Secret: true, Targets: []Target{TargetHelmSecret, TargetEnvPrivate, TargetEnvSaaS}, Default: "", HelmValue: "mfaEncryptionKey", HelmDefault: "", HelmDefaultSet: true, Note: "32 random bytes in standard base64; startup fails without it outside APP_ENV=dev/test"},
	{Name: "IDP_ENCRYPTION_KEY", Kind: KindBackend, Consumers: []string{"auth", "admin", "worker"}, Secret: true, Targets: []Target{TargetHelmSecret, TargetEnvPrivate, TargetEnvSaaS}, Default: "", HelmValue: "idpEncryptionKey", HelmDefault: "", HelmDefaultSet: true, Note: "32 random bytes in standard base64; startup fails without it outside APP_ENV=dev/test"},
	{Name: "ALIYUN_SMS_ACCESS_KEY_ID", Kind: KindBackend, Consumers: []string{"worker"}, Secret: true, Targets: []Target{TargetHelmSecret}, Default: "", HelmValue: "aliyunAccessKeyID"},
	{Name: "ALIYUN_SMS_ACCESS_KEY_SECRET", Kind: KindBackend, Consumers: []string{"worker"}, Secret: true, Targets: []Target{TargetHelmSecret}, Default: "", HelmValue: "aliyunAccessKeySecret"},
	{Name: "ALIYUN_SMS_REGION_ID", Kind: KindBackend, Consumers: []string{"worker"}, Targets: []Target{TargetHelmSecret}, Default: "cn-hangzhou", HelmValue: "aliyunSMSRegionID"},
	{Name: "ALIYUN_SMS_ENDPOINT", Kind: KindBackend, Consumers: []string{"worker"}, Targets: []Target{TargetHelmSecret}, Default: "", HelmValue: "aliyunSMSEndpoint"},
	{Name: "ALIYUN_SMS_SIGN_NAME", Kind: KindBackend, Consumers: []string{"worker"}, Targets: []Target{TargetHelmSecret}, Default: "", HelmValue: "aliyunSMSSignName"},
	{Name: "ALIYUN_SMS_TEMPLATE_CODE", Kind: KindBackend, Consumers: []string{"worker"}, Targets: []Target{TargetHelmSecret}, Default: "", HelmValue: "aliyunSMSTemplateCode"},
	{Name: "MYSQL_PASSWORD", Kind: KindBackend, Consumers: []string{"deployment"}, Secret: true, Targets: []Target{TargetHelmSecret}, Default: "", HelmValue: "mysqlPassword"},
	{Name: "AUDIT_CHECKPOINT_KEY", Kind: KindBackend, Consumers: []string{"worker"}, Secret: true, Default: "", Note: "test/local checkpoint key; not injected by standard deployment artifacts"},
	{Name: "AUDIT_CHECKPOINT_FILE", Kind: KindBackend, Consumers: []string{"worker"}, Default: "", Note: "test/local checkpoint file"},
	{Name: "AUDIT_CHECKPOINT_TIMEOUT_MS", Kind: KindInternal, Consumers: []string{"worker"}, Default: "30000", Note: "per-tenant audit checkpoint export timeout"},

	// ECS-only wiring. Runtime services never mount the seed; only the one-shot
	// `admin-apiserver --initialize-only` container receives IAM_SEED_FILE via -e.
	{Name: "IAM_SEED_FILE", Kind: KindBackend, Consumers: []string{"admin"}, Targets: []Target{TargetECSRuntime}, Default: "/etc/iam/seed.dev.json", ECSTemplate: "/etc/iam/seed.dev.json", ECSClear: true, Note: "ECS runtime clears it; only the one-shot --initialize-only container receives it via explicit -e"},

	// Database pool tuning keys (db.Open defaults; no deployment artifact injects them).
	{Name: "DB_MAX_OPEN_CONNS", Kind: KindInternal, Consumers: []string{"auth", "admin", "worker", "bootstrap"}, Default: "25"},
	{Name: "DB_MAX_IDLE_CONNS", Kind: KindInternal, Consumers: []string{"auth", "admin", "worker", "bootstrap"}, Default: "10"},
	{Name: "DB_CONN_MAX_LIFETIME_SECONDS", Kind: KindInternal, Consumers: []string{"auth", "admin", "worker", "bootstrap"}, Default: "1800"},
	{Name: "DB_CONN_MAX_IDLE_TIME_SECONDS", Kind: KindInternal, Consumers: []string{"auth", "admin", "worker", "bootstrap"}, Default: "300"},

	// Worker-only keys.
	{Name: "WORKER_HEALTH_ADDR", Kind: KindBackend, Consumers: []string{"worker"}, Targets: []Target{TargetHelmConfigMap}, Default: ":8082", HelmValue: "workerHealthAddr"},
	{Name: "WORKER_RELAY_OWNER", Kind: KindInternal, Consumers: []string{"worker"}, Default: ""},
	{Name: "RELAY_POLL_MS", Kind: KindInternal, Consumers: []string{"worker"}, Default: "200"},
	{Name: "RELAY_BATCH", Kind: KindInternal, Consumers: []string{"worker"}, Default: "32"},
	{Name: "RELAY_MAX_ATTEMPTS", Kind: KindInternal, Consumers: []string{"worker"}, Default: "5"},
	{Name: "GDPR_PURGE_INTERVAL_MS", Kind: KindInternal, Consumers: []string{"worker"}, Default: "3600000", Note: "fixed-rate hard-delete sweep for due deletion requests"},
	{Name: "GDPR_PURGE_BATCH", Kind: KindInternal, Consumers: []string{"worker"}, Default: "100"},
	{Name: "RETENTION_DAYS", Kind: KindInternal, Consumers: []string{"worker"}, Default: "30", Note: "retention and idempotency/replay window for terminal outbox, receipt, delivery and operation rows"},
	{Name: "RETENTION_SWEEP_INTERVAL_MS", Kind: KindInternal, Consumers: []string{"worker"}, Default: "3600000"},
	{Name: "RETENTION_BATCH", Kind: KindInternal, Consumers: []string{"worker"}, Default: "500"},
	{Name: "MQ_RETRY_DELAYS_MS", Kind: KindInternal, Consumers: []string{"worker", "admin"}, Default: ""},
	{Name: "MQ_PREFETCH_COUNT", Kind: KindInternal, Consumers: []string{"worker", "admin"}, Default: ""},
	{Name: "MQ_PUBLISH_CONFIRM_TIMEOUT", Kind: KindInternal, Consumers: []string{"worker", "admin"}, Default: ""},

	// Auth-only internal keys.
	{Name: "AUTH_INSTANCE_ID", Kind: KindInternal, Consumers: []string{"auth"}, Default: ""},
	{Name: "SAML_SP_CERT_FILE", Kind: KindInternal, Consumers: []string{"auth"}, Default: ""},
	{Name: "SAML_SP_KEY_FILE", Kind: KindInternal, Consumers: []string{"auth"}, Default: ""},
	{Name: "WEBAUTHN_RP_DISPLAY_NAME", Kind: KindInternal, Consumers: []string{"auth"}, Default: ""},
	{Name: "BACKCHANNEL_RETRY_BASE_MS", Kind: KindInternal, Consumers: []string{"auth"}, Default: "1000"},
	{Name: "TENANT_ADMISSION_CACHE_TTL_SECONDS", Kind: KindInternal, Consumers: []string{"auth"}, Default: "30"},

	// CLI-only keys.
	{Name: "IAM_TOKEN", Kind: KindInternal, Consumers: []string{"iamctl"}, Default: "", Note: "CLI token; never injected by deployment artifacts"},
	{Name: "IAM_USER_PASSWORD", Kind: KindInternal, Consumers: []string{"iamctl"}, Default: "", Note: "CLI password fallback; never injected by deployment artifacts"},

	// Frontend runtime keys (nginx templates + /config.json).
	{Name: "AUTH_UPSTREAM", Kind: KindFrontend, Consumers: []string{"pages", "console"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerPages, TargetDockerConsole}, Default: "http://auth-service:8080", ECSTemplate: "http://auth-service:8080"},
	{Name: "ADMIN_UPSTREAM", Kind: KindFrontend, Consumers: []string{"console"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerConsole}, Default: "http://admin-apiserver:8081", ECSTemplate: "http://admin-apiserver:8081"},
	{Name: "EXTERNAL_SCHEME", Kind: KindFrontend, Consumers: []string{"pages", "console"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerPages, TargetDockerConsole}, Default: "https", HelmValue: "externalScheme", ECSTemplate: "https"},
	{Name: "PAGES_TENANT_ID", Kind: KindFrontend, Consumers: []string{"pages"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerPages}, Default: "t-bootstrap", HelmValue: "pagesTenantID", ECSTemplate: "$TENANT"},
	{Name: "PAGES_ISSUER", Kind: KindFrontend, Consumers: []string{"pages"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerPages}, Default: "https://auth.example.com", ECSTemplate: "$PAGES_URL"},
	{Name: "PAGES_CLIENT_ID", Kind: KindFrontend, Consumers: []string{"pages"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerPages}, Default: "pages-web", HelmValue: "pagesClientID", ECSTemplate: "$PAGES_CLIENT_ID"},
	{Name: "CONSOLE_LOGIN_BASE", Kind: KindFrontend, Consumers: []string{"console"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerConsole}, Default: "https://pages.example.com", ECSTemplate: "$PAGES_URL"},
	{Name: "CONSOLE_AUTH_BASE", Kind: KindFrontend, Consumers: []string{"console"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerConsole}, Default: "https://auth.example.com", ECSTemplate: "$PAGES_URL"},
	{Name: "CONSOLE_ADMIN_BASE", Kind: KindFrontend, Consumers: []string{"console"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerConsole}, Default: "", ECSTemplate: ""},
	{Name: "CONSOLE_TENANT", Kind: KindFrontend, Consumers: []string{"console"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerConsole}, Default: "t-bootstrap", ECSTemplate: "$TENANT"},
	{Name: "CONSOLE_CLIENT_ID", Kind: KindFrontend, Consumers: []string{"console"}, Targets: []Target{TargetECSFrontend, TargetHelmFrontend, TargetDockerConsole}, Default: "console", HelmValue: "consoleClientID", ECSTemplate: "$CONSOLE_CLIENT_ID"},

	// Vite build-time keys.
	{Name: "VITE_IAM_TENANT", Kind: KindBuild, Consumers: []string{"console"}, Targets: []Target{TargetEnvLocal}, Default: "t-bootstrap"},
	{Name: "VITE_IAM_AUTH_BASE", Kind: KindBuild, Consumers: []string{"console"}, Targets: []Target{TargetEnvLocal}, Default: "http://localhost:8080"},
	{Name: "VITE_IAM_LOGIN_BASE", Kind: KindBuild, Consumers: []string{"console"}, Targets: []Target{TargetEnvLocal}, Default: "http://localhost:5173"},
	{Name: "VITE_IAM_REDIRECT_URI", Kind: KindBuild, Consumers: []string{"console"}, Targets: []Target{TargetEnvLocal}, Default: "http://localhost:5174/"},
	{Name: "VITE_IAM_ADMIN_BASE", Kind: KindBuild, Consumers: []string{"console"}, Default: ""},
	{Name: "VITE_IAM_CLIENT_ID", Kind: KindBuild, Consumers: []string{"console"}, Default: ""},
}

// Keys returns the manifest keys sorted by name.
func Keys() []EnvKey {
	out := append([]EnvKey(nil), EnvKeys...)
	sortKeys(out)
	return out
}

// ByName returns the declared key with the given name.
func ByName(name string) (EnvKey, bool) {
	for _, k := range EnvKeys {
		if k.Name == name {
			return k, true
		}
	}
	return EnvKey{}, false
}

// HasTarget reports whether key is injected into the given artifact.
func HasTarget(key EnvKey, target Target) bool {
	for _, t := range key.Targets {
		if t == target {
			return true
		}
	}
	return false
}
