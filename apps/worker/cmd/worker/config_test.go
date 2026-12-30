package main

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/configenv"
)

// testIDPKey 是 32 个 'x' 的标准 base64，形状与生产 IDP_ENCRYPTION_KEY 一致。
const testIDPKey = "eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHg="

func TestWorkerLoadConfigUsesSharedDefaults(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DBDSN != configenv.DefaultDBDSN || cfg.SMTPFrom != configenv.DefaultSMTPFrom {
		t.Fatalf("worker defaults drifted: dsn=%q from=%q", cfg.DBDSN, cfg.SMTPFrom)
	}
	if cfg.SMTPPort != configenv.DefaultSMTPPort || cfg.WebhookBackoff != 200*time.Millisecond {
		t.Fatalf("numeric defaults drifted: port=%d backoff=%v", cfg.SMTPPort, cfg.WebhookBackoff)
	}
	if cfg.SMTPFromName != "IAM" || cfg.HealthAddr != ":8082" {
		t.Fatalf("worker defaults drifted: from_name=%q health=%q", cfg.SMTPFromName, cfg.HealthAddr)
	}
	if cfg.AuditCheckpointTimeout != 30*time.Second {
		t.Fatalf("audit checkpoint per-tenant timeout default = %v, want 30s", cfg.AuditCheckpointTimeout)
	}
	t.Setenv("SMTP_FROM_NAME", "Custom Mail")
	cfg, err = LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SMTPFromName != "Custom Mail" {
		t.Fatalf("SMTP_FROM_NAME not wired into worker config: %q", cfg.SMTPFromName)
	}
}

func TestWorkerLoadConfigRejectsSilentlySwallowedValues(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	t.Setenv("SMTP_PORT", "abc")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "SMTP_PORT") {
		t.Fatalf("bad SMTP_PORT must fail at startup, got %v", err)
	}
	t.Setenv("SMTP_PORT", "587")
	t.Setenv("RELAY_BATCH", "0")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "RELAY_BATCH") {
		t.Fatalf("non-positive RELAY_BATCH must fail at startup, got %v", err)
	}
	t.Setenv("RELAY_BATCH", "32")
	t.Setenv("AUDIT_CHECKPOINT_KEY", "not-base64")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "AUDIT_CHECKPOINT_KEY") {
		t.Fatalf("bad checkpoint key must fail at startup, got %v", err)
	}
	t.Setenv("AUDIT_CHECKPOINT_KEY", "")
	t.Setenv("AUDIT_CHECKPOINT_TIMEOUT_MS", "0")
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "AUDIT_CHECKPOINT_TIMEOUT_MS") {
		t.Fatalf("non-positive checkpoint timeout must fail at startup, got %v", err)
	}
}

// Webhook 签名密钥在投递时经 secret 包解密；生产缺密钥必须启动失败（INFRA-01）。
func TestWorkerLoadConfigRejectsMissingEncryptionKeyOutsideDev(t *testing.T) {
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
