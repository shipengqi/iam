// Package authapp composes the auth-service graph. main only loads config,
// opens shared infrastructure, and runs the resulting App.
package authapp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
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

	addr := env("AUTH_ADDR", ":8080")
	smtpPort, _ := strconv.Atoi(env("SMTP_PORT", "587"))
	return Config{
		Addr:             addr,
		DBDriver:         env("DB_DRIVER", "postgres"),
		DBDSN:            env("DB_DSN", "postgres://iam:iam_dev@localhost:5432/iam?sslmode=disable"),
		Issuer:           env("AUTH_ISSUER", "http://localhost"+addr),
		ResourceAudience: env("AUTH_RESOURCE_AUDIENCE", oidc.AdminAudience),
		CookieSecure:     policy.Secure,
		Region:           os.Getenv("AUTH_REGION"),
		PagesBaseURL:     os.Getenv("PAGES_BASE_URL"),
		InstanceID:       env("AUTH_INSTANCE_ID", ""),
		Version:          version,

		GRPCAddr:         grpcListenAddr(),
		GRPCCertFile:     os.Getenv("AUTH_GRPC_TLS_CERT_FILE"),
		GRPCKeyFile:      os.Getenv("AUTH_GRPC_TLS_KEY_FILE"),
		GRPCClientCAFile: os.Getenv("AUTH_GRPC_TLS_CLIENT_CA_FILE"),

		MFASecretKey: mfaKey,
		SAMLCertFile: os.Getenv("SAML_SP_CERT_FILE"),
		SAMLKeyFile:  os.Getenv("SAML_SP_KEY_FILE"),
		RedisOptions: redisOptions,
		MQDriver:     env("MQ_DRIVER", "memory"),
		PolicyTTL:    secondsEnv("POLICY_CACHE_TTL_SECONDS", 30),
		Reconcile:    secondsEnv("POLICY_RECONCILE_SECONDS", 300),
		Backchannel:  millisEnv("BACKCHANNEL_RETRY_BASE_MS", 1000),

		SMTPHost:     os.Getenv("SMTP_HOST"),
		SMTPPort:     smtpPort,
		SMTPUser:     os.Getenv("SMTP_USER"),
		SMTPPassword: os.Getenv("SMTP_PASSWORD"),
		SMTPFrom:     env("SMTP_FROM", "noreply@localhost"),
		SMTPFromName: "IAM",
		SMTPUseTLS:   os.Getenv("SMTP_TLS") == "true",
	}, nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// grpcListenAddr is auth-service's own gRPC listen address, distinct from the
// address callers dial. The legacy AUTH_GRPC_ADDR is deliberately ignored.
func grpcListenAddr() string {
	return env("AUTH_GRPC_LISTEN_ADDR", ":18090")
}

func secondsEnv(key string, fallback int) time.Duration {
	if parsed, err := strconv.Atoi(env(key, strconv.Itoa(fallback))); err == nil && parsed > 0 {
		return time.Duration(parsed) * time.Second
	}
	return time.Duration(fallback) * time.Second
}

func millisEnv(key string, fallback int) time.Duration {
	if parsed, err := strconv.Atoi(env(key, strconv.Itoa(fallback))); err == nil && parsed > 0 {
		return time.Duration(parsed) * time.Millisecond
	}
	return time.Duration(fallback) * time.Millisecond
}

// redisOptionsFromEnv lets deployment config reach Redis; rediss:// enables
// TLS. An invalid URL fails startup instead of silently falling back to memory.
func redisOptionsFromEnv() (*redis.Options, error) {
	if raw := strings.TrimSpace(os.Getenv("REDIS_URL")); raw != "" {
		return redis.ParseURL(raw)
	}
	return &redis.Options{Addr: env("REDIS_ADDR", "localhost:6379")}, nil
}
