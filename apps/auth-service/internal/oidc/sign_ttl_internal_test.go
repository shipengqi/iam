package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
)

// TestSignTokensUsesIndependentIDTTL 守护 access 与 id_token 的 TTL 是两个独立字段：
// 只改 idTTL 时 id_token 的 exp-iat 必须随之变化，而 ExpiresIn 仍反映 access TTL。
// 该用例放在包内，直接改写未导出的 TTL 字段，无需为测试扩公开 API。
func TestSignTokensUsesIndependentIDTTL(t *testing.T) {
	km := NewKeyManager("https://auth.example.com", NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	flow := NewFlow(NewMemoryCodeStore(), NewMemoryRefreshStore(), km, tenantadmission.NewStubAdmission(), flowTestClients{})
	flow.accessTTL = 10 * time.Minute
	flow.idTTL = 2 * time.Hour

	ctx := context.Background()
	resp, err := flow.signTokens(ctx, nil, "u1", "t1", "app1", "", "refresh-token", 1, "", 1, AuthRequest{Scope: "openid"})
	if err != nil {
		t.Fatal(err)
	}
	access, err := km.VerifyToken(ctx, resp.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	idToken, err := km.VerifyIDToken(ctx, resp.IDToken, "app1")
	if err != nil {
		t.Fatal(err)
	}
	if got := access.Expires - access.IssuedAt; got != int64((10 * time.Minute).Seconds()) {
		t.Fatalf("access ttl = %d, want 600", got)
	}
	if got := idToken.Expires - idToken.IssuedAt; got != int64((2 * time.Hour).Seconds()) {
		t.Fatalf("id_token ttl = %d, want 7200（不得复用 accessTTL）", got)
	}
	if resp.ExpiresIn != int((10 * time.Minute).Seconds()) {
		t.Fatalf("ExpiresIn = %d, want 600（必须反映 access TTL）", resp.ExpiresIn)
	}
}
