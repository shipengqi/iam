package oidc_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
)

func TestDPoPJKTBindsToAccessToken(t *testing.T) {
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	km.GenerateKey("t1")
	flow := oidc.NewFlow(nil, nil, km, tenantadmission.NewStubAdmission(), serviceClients{})
	const jkt = "test-jkt-thumbprint"

	ctx := oidc.WithClientAuthentication(context.Background(), "t1", "sa", "client_secret_basic", "sa.secret")
	ctx = oidc.WithDPoP(ctx, jkt)
	tokens, err := flow.ClientCredentials(ctx, "t1", "sa", "billing.read", oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	claims, err := km.VerifyAccessToken(context.Background(), tokens.AccessToken, oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if claims.CNFJKT != jkt {
		t.Fatalf("cnf jkt = %q, want %q", claims.CNFJKT, jkt)
	}
	// RFC 9449 §5：绑定 token 必须以 DPoP 交付，客户端才会附带持有证明。
	if tokens.TokenType != "DPoP" {
		t.Fatalf("token_type = %q, want DPoP", tokens.TokenType)
	}

	// 不带 DPoP 上下文签发的 token 必须没有 cnf，保持 bearer 语义。
	ctx2 := oidc.WithClientAuthentication(context.Background(), "t1", "sa", "client_secret_basic", "sa.secret")
	tokens2, err := flow.ClientCredentials(ctx2, "t1", "sa", "billing.read", oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("issue bearer: %v", err)
	}
	claims2, err := km.VerifyAccessToken(context.Background(), tokens2.AccessToken, oidc.UserinfoAudience)
	if err != nil {
		t.Fatalf("verify bearer: %v", err)
	}
	if claims2.CNFJKT != "" {
		t.Fatalf("bearer token must not have cnf, got %q", claims2.CNFJKT)
	}
	if tokens2.TokenType != "Bearer" {
		t.Fatalf("token_type = %q, want Bearer", tokens2.TokenType)
	}
}
