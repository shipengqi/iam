package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"time"

	internalauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/configenv"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// Config is the complete startup contract of admin-apiserver. The process
// composes infrastructure from it; no module reads these keys directly.
type Config struct {
	Addr     string
	DBDriver string
	DBDSN    string
	SeedFile string
	MQDriver string

	// AuditCheckpointKey 是已解码并校验过最小长度的 HMAC 密钥；空表示关闭签名检查点。
	AuditCheckpointKey []byte

	AuthGRPCTarget        string
	AuthGRPCTLSCertFile   string
	AuthGRPCTLSKeyFile    string
	AuthGRPCTLSCAFile     string
	AuthGRPCTLSServerName string
	AuthGRPCHealthCheck   bool
	AuthGRPCHealthTimeout time.Duration
	Resilience            internalauth.ResilienceConfig
}

// LoadConfig validates every admin startup input before the database and gRPC
// client are opened. A malformed value is an error, never a silent default.
func LoadConfig() (Config, error) {
	var cfg Config
	var err error
	cfg.Addr = configenv.String("ADMIN_ADDR", ":8081")
	cfg.DBDriver = configenv.String("DB_DRIVER", configenv.DefaultDBDriver)
	cfg.DBDSN = configenv.String("DB_DSN", configenv.DefaultDBDSN)
	cfg.SeedFile = os.Getenv("IAM_SEED_FILE")
	cfg.MQDriver = configenv.String("MQ_DRIVER", configenv.DefaultMQDriver)
	// IdP / Webhook 凭据经 secret 包加密落库；缺少密钥时不写明文，启动即失败。
	if err := secret.Configure(configenv.String("APP_ENV", "prod")); err != nil {
		return Config{}, fmt.Errorf("admin config: %w", err)
	}

	// 审计检查点密钥一旦配置就必须可解析且满足最小长度；畸形值启动即失败，
	// 不允许静默退化成「未配置校验器」。
	if raw := strings.TrimSpace(os.Getenv("AUDIT_CHECKPOINT_KEY")); raw != "" {
		key, err := base64.StdEncoding.DecodeString(raw)
		if err != nil {
			return Config{}, fmt.Errorf("admin config: AUDIT_CHECKPOINT_KEY must be base64: %w", err)
		}
		if _, err := auditchain.NewHMACCheckpointSigner(key); err != nil {
			return Config{}, fmt.Errorf("admin config: AUDIT_CHECKPOINT_KEY is invalid: %w", err)
		}
		cfg.AuditCheckpointKey = key
	}

	cfg.AuthGRPCTarget = configenv.String("AUTH_GRPC_TARGET", configenv.DefaultGRPCTarget)
	cfg.AuthGRPCTLSCertFile = os.Getenv("ADMIN_AUTH_GRPC_TLS_CERT_FILE")
	cfg.AuthGRPCTLSKeyFile = os.Getenv("ADMIN_AUTH_GRPC_TLS_KEY_FILE")
	cfg.AuthGRPCTLSCAFile = os.Getenv("ADMIN_AUTH_GRPC_TLS_CA_FILE")
	cfg.AuthGRPCTLSServerName = os.Getenv("ADMIN_AUTH_GRPC_TLS_SERVER_NAME")
	cfg.AuthGRPCHealthCheck, err = configenv.Bool("AUTH_GRPC_HEALTH_CHECK", false)
	if err != nil {
		return Config{}, fmt.Errorf("admin config: %w", err)
	}
	cfg.AuthGRPCHealthTimeout, err = configenv.Duration("AUTH_GRPC_HEALTH_TIMEOUT_MS", 1000*time.Millisecond, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("admin config: %w", err)
	}

	cfg.Resilience = internalauth.DefaultResilienceConfig()
	cfg.Resilience.MaxAttempts, err = configenv.PositiveInt("AUTH_GRPC_RETRY_MAX", cfg.Resilience.MaxAttempts)
	if err != nil {
		return Config{}, fmt.Errorf("admin config: %w", err)
	}
	cfg.Resilience.FailureThreshold, err = configenv.PositiveInt("AUTH_GRPC_CIRCUIT_FAILURE_THRESHOLD", cfg.Resilience.FailureThreshold)
	if err != nil {
		return Config{}, fmt.Errorf("admin config: %w", err)
	}
	cfg.Resilience.Backoff, err = configenv.Duration("AUTH_GRPC_RETRY_BACKOFF_MS", cfg.Resilience.Backoff, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("admin config: %w", err)
	}
	cfg.Resilience.Cooldown, err = configenv.Duration("AUTH_GRPC_CIRCUIT_COOLDOWN_MS", cfg.Resilience.Cooldown, time.Millisecond)
	if err != nil {
		return Config{}, fmt.Errorf("admin config: %w", err)
	}
	return cfg, nil
}
