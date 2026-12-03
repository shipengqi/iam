package main

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/configenv"
)

func TestWorkerLoadConfigUsesSharedDefaults(t *testing.T) {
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
}

func TestWorkerLoadConfigRejectsSilentlySwallowedValues(t *testing.T) {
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
}
