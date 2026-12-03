package main

import (
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/configenv"
)

func TestAdminLoadConfigUsesSharedDefaults(t *testing.T) {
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

func TestAdminLoadConfigRejectsMalformedResilienceValues(t *testing.T) {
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
