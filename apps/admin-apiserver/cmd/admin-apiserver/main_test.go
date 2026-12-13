package main

import "testing"

func TestAuthGRPCTargetSeparatesFromListen(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	t.Setenv("AUTH_GRPC_TARGET", "auth-svc:18090")
	t.Setenv("AUTH_GRPC_LISTEN_ADDR", ":19090")
	t.Setenv("AUTH_GRPC_ADDR", "legacy:18090")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AuthGRPCTarget; got != "auth-svc:18090" {
		t.Fatalf("target = %q, want new var", got)
	}
}

func TestAuthGRPCTargetIgnoresLegacyVar(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", testIDPKey)
	t.Setenv("AUTH_GRPC_TARGET", "")
	t.Setenv("AUTH_GRPC_ADDR", "legacy:18090")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AuthGRPCTarget; got != "localhost:18090" {
		t.Fatalf("legacy AUTH_GRPC_ADDR must be ignored, got %q", got)
	}
}
