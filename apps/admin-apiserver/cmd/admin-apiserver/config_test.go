package main

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/configenv"
)

// testIDPKey 是 32 个 'x' 的标准 base64，形状与生产 IDP_ENCRYPTION_KEY 一致。
const testIDPKey = "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg="

func TestAdminLoadConfigUsesSharedDefaults(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBDSN != configenv.DefaultDBDSN || cfg.AuthGRPCTarget != configenv.DefaultGRPCTarget {
		t.Fatalf("admin defaults drifted: dsn=%q target=%q", cfg.DBDSN, cfg.AuthGRPCTarget)
	}
	if cfg.Resilience.MaxAttempts != 2 || cfg.AuthGRPCHealthTimeout != time.Second {
		t.Fatalf("resilience defaults drifted: attempts=%d timeout=%v", cfg.Resilience.MaxAttempts, cfg.AuthGRPCHealthTimeout)
	}
}

func TestAdminLoadConfigIgnoresBrokerConfiguration(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	t.Setenv("MQ_DRIVER", "unsupported-driver")
	t.Setenv("RABBITMQ_URL", "invalid-url")
	t.Setenv("KAFKA_BROKERS", "unreachable:1")
	if _, err := LoadConfig(); err != nil {
		t.Fatalf("broker configuration must not affect admin startup: %v", err)
	}
}

func TestAdminLoadConfigRejectsMalformedResilienceValues(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	t.Setenv("AUTH_GRPC_RETRY_MAX", "abc")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "AUTH_GRPC_RETRY_MAX") {
		t.Fatalf("malformed retry count must fail at startup, got %v", err)
	}
	t.Setenv("AUTH_GRPC_RETRY_MAX", "2")
	t.Setenv("AUTH_GRPC_HEALTH_CHECK", "not-bool")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "AUTH_GRPC_HEALTH_CHECK") {
		t.Fatalf("malformed health flag must fail at startup, got %v", err)
	}
}

// AUDIT_CHECKPOINT_KEY 一旦配置就必须可解码且满足最小长度；畸形值启动失败，
// 不能静默退化成「未配置检查点校验器」（ADMIN-28）。
func TestAdminLoadConfigValidatesAuditCheckpointKey(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)

	t.Setenv("AUDIT_CHECKPOINT_KEY", "not-base64")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "AUDIT_CHECKPOINT_KEY") {
		t.Fatalf("malformed base64 key must fail at startup, got %v", err)
	}

	t.Setenv("AUDIT_CHECKPOINT_KEY", "c2hvcnQ=") // "short": 5 bytes, below 16-byte minimum
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "AUDIT_CHECKPOINT_KEY") {
		t.Fatalf("short checkpoint key must fail at startup, got %v", err)
	}

	t.Setenv("AUDIT_CHECKPOINT_KEY", testIDPKey)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("valid checkpoint key must load: %v", err)
	}
	if len(cfg.AuditCheckpointKey) < 16 {
		t.Fatalf("decoded checkpoint key too short: %d bytes", len(cfg.AuditCheckpointKey))
	}

	t.Setenv("AUDIT_CHECKPOINT_KEY", "")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatalf("empty checkpoint key must load: %v", err)
	}
	if len(cfg.AuditCheckpointKey) != 0 {
		t.Fatalf("empty checkpoint key must stay disabled, got %d bytes", len(cfg.AuditCheckpointKey))
	}
}

// IdP 与 Webhook 凭据经 secret 包加密落库；生产缺密钥必须启动失败（INFRA-01）。
func TestAdminLoadConfigRejectsMissingEncryptionKeyOutsideDev(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", "")
	t.Setenv("APP_ENV", "prod")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "IDP_ENCRYPTION_KEY") {
		t.Fatalf("expected IDP key validation error, got %v", err)
	}
	t.Setenv("APP_ENV", "dev")
	if _, err := LoadConfig(); err != nil {
		t.Fatalf("dev must allow plaintext config: %v", err)
	}
}
