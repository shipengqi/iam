// Package authapp composes the auth-service graph. main only loads config,
// opens shared infrastructure, and runs the resulting App.
package authapp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/configenv"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/pagelinks"
	"github.com/iam-platform/iam/packages/go/platform/passwordleak"
	"github.com/iam-platform/iam/packages/go/platform/secret"
	"github.com/redis/go-redis/v9"
)

// Config is everything the composition root needs from the process
// environment. Infrastructure handles are supplied separately to Build so a
// caller owns their lifecycle.
type Config struct {
	Addr             string
	DBDriver         string
	DBDSN            string
	Issuer           string
	ResourceAudience string
	CookieSecure     func(*http.Request) bool
	Region           string
	PagesBaseURL     string
	InstanceID       string
	Version          string

	GRPCAddr         string
	GRPCCertFile     string
	GRPCKeyFile      string
	GRPCClientCAFile string

	MFASecretKey []byte
	SAMLCertFile string
	SAMLKeyFile  string
	RedisOptions *redis.Options
	MQDriver     string
	PolicyTTL    time.Duration
	Reconcile    time.Duration
	Backchannel  time.Duration
	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPassword string
	SMTPFrom     string
	SMTPFromName string
	SMTPUseTLS   bool
	MailRequired bool

	RateLimitLogin int
	RateLimitToken int

	LeakChecker domain.PasswordLeakChecker
}

// LoadConfig parses and validates startup configuration. A configuration error
// is returned before any infrastructure is touched.
func LoadConfig(version string) (Config, error) {
	policy, err := httpmiddleware.SecureCookiePolicyFromEnv()
	if err != nil {
		return Config{}, fmt.Errorf("auth config: invalid external HTTPS policy: %w", err)
	}
	redisOptions, err := redisOptionsFromEnv()
	if err != nil {
		return Config{}, fmt.Errorf("auth config: invalid REDIS_URL: %w", err)
	}
	mfaKey, err := base64.StdEncoding.DecodeString(os.Getenv("MFA_ENCRYPTION_KEY"))
	if err != nil || len(mfaKey) != 32 {
		return Config{}, errors.New("auth config: MFA_ENCRYPTION_KEY must encode 32 bytes")
	}
	appEnv := configenv.String("APP_ENV", "prod")
	// OIDC 签名私钥、IdP/webhook 密钥都经 secret 包加密落库；密钥缺失时绝不
	// 明文存储，因此把校验提前到启动期，与 MFA 密钥同等对待。
	if err := secret.Configure(appEnv); err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}

	addr := configenv.String("AUTH_ADDR", ":8080")
	smtpPort, err := configenv.PositiveInt("SMTP_PORT", configenv.DefaultSMTPPort)
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	policyTTL, err := configenv.Duration("POLICY_CACHE_TTL_SECONDS", 30*time.Second, time.Second)
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	reconcile, err := configenv.Duration("POLICY_RECONCILE_SECONDS", 300*time.Second, time.Second)
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	backchannel, err := configenv.Duration("BACKCHANNEL_RETRY_BASE_MS", 1000*time.Millisecond, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	rateLogin, err := configenv.PositiveInt("RATE_LIMIT_LOGIN", 10)
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	rateToken, err := configenv.PositiveInt("RATE_LIMIT_TOKEN", 60)
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	smtpTLS, err := configenv.Bool("SMTP_TLS", false)
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	mailRequired, err := configenv.Bool("MAIL_REQUIRED", false)
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	leakChecker, err := passwordleak.FromEnv()
	if err != nil {
		return Config{}, fmt.Errorf("auth config: %w", err)
	}
	samlCertFile := os.Getenv("SAML_SP_CERT_FILE")
	samlKeyFile := os.Getenv("SAML_SP_KEY_FILE")
	if (samlCertFile == "") != (samlKeyFile == "") {
		return Config{}, errors.New("auth config: SAML_SP_CERT_FILE and SAML_SP_KEY_FILE must be set together")
	}
	pagesBaseURL := strings.TrimSpace(os.Getenv("PAGES_BASE_URL"))
	// 邮件链路必需时，发信主机与重置链接根地址缺一不可；不再静默降级到
	// NoopMailer 或 localhost，避免生产环境发出不可达的重置链接。
	if mailRequired && (os.Getenv("SMTP_HOST") == "" || pagesBaseURL == "") {
		return Config{}, errors.New("auth config: MAIL_REQUIRED needs SMTP_HOST and PAGES_BASE_URL")
	}
	if pagesBaseURL != "" {
		if err := pagelinks.ValidateBase(pagesBaseURL); err != nil {
			return Config{}, fmt.Errorf("auth config: PAGES_BASE_URL: %w", err)
		}
	}
	return Config{
		Addr:             addr,
		DBDriver:         configenv.String("DB_DRIVER", configenv.DefaultDBDriver),
		DBDSN:            configenv.String("DB_DSN", configenv.DefaultDBDSN),
		Issuer:           configenv.String("AUTH_ISSUER", "http://localhost"+addr),
		ResourceAudience: configenv.String("AUTH_RESOURCE_AUDIENCE", oidc.AdminAudience),
		CookieSecure:     policy.Secure,
		Region:           os.Getenv("AUTH_REGION"),
		PagesBaseURL:     pagesBaseURL,
		InstanceID:       configenv.String("AUTH_INSTANCE_ID", ""),
		Version:          version,

		GRPCAddr:         grpcListenAddr(),
		GRPCCertFile:     os.Getenv("AUTH_GRPC_TLS_CERT_FILE"),
		GRPCKeyFile:      os.Getenv("AUTH_GRPC_TLS_KEY_FILE"),
		GRPCClientCAFile: os.Getenv("AUTH_GRPC_TLS_CLIENT_CA_FILE"),

		MFASecretKey: mfaKey,
		SAMLCertFile: samlCertFile,
		SAMLKeyFile:  samlKeyFile,
		RedisOptions: redisOptions,
		MQDriver:     configenv.String("MQ_DRIVER", configenv.DefaultMQDriver),
		PolicyTTL:    policyTTL,
		Reconcile:    reconcile,
		Backchannel:  backchannel,

		SMTPHost:       os.Getenv("SMTP_HOST"),
		SMTPPort:       smtpPort,
		SMTPUser:       os.Getenv("SMTP_USER"),
		SMTPPassword:   os.Getenv("SMTP_PASSWORD"),
		SMTPFrom:       configenv.String("SMTP_FROM", configenv.DefaultSMTPFrom),
		SMTPFromName:   configenv.String("SMTP_FROM_NAME", "IAM"),
		SMTPUseTLS:     smtpTLS,
		MailRequired:   mailRequired,
		RateLimitLogin: rateLogin,
		RateLimitToken: rateToken,
		LeakChecker:    leakChecker,
	}, nil
}

// grpcListenAddr is auth-service's own gRPC listen address, distinct from the
// address callers dial. The legacy AUTH_GRPC_ADDR is deliberately ignored.
func grpcListenAddr() string {
	return configenv.String("AUTH_GRPC_LISTEN_ADDR", ":18090")
}

// redisOptionsFromEnv lets deployment config reach Redis; rediss:// enables
// TLS. An invalid URL fails startup instead of silently falling back to memory.
func redisOptionsFromEnv() (*redis.Options, error) {
	if raw := strings.TrimSpace(os.Getenv("REDIS_URL")); raw != "" {
		return redis.ParseURL(raw)
	}
	return &redis.Options{Addr: configenv.String("REDIS_ADDR", configenv.DefaultRedisAddr)}, nil
}
