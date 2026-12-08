package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
)

// TestSignTokensUsesIndependentIDTTL 守护 access 与 id_token 的 TTL 来源互相独立：
// access 寿命来自租户策略，id_token 是固定的登录收据语义，不随租户配置变化。
// 该用例放在包内，直接改写未导出的 idTTL，无需为测试扩公开 API。
func TestSignTokensUsesIndependentIDTTL(t *testing.T) {
	km := NewKeyManager("https://auth.example.com", NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.Token.AccessTTLSeconds = 600
	adm := tenantadmission.NewAdmission(cfg, "", 1)
	flow := NewFlow(NewMemoryCodeStore(), NewMemoryRefreshStore(), km, tenantadmission.NewStubAdmission(), flowTestClients{})
	flow.idTTL = 2 * time.Hour

	ctx := context.Background()
	resp, accessExpiry, err := flow.signTokens(ctx, adm, "u1", "t1", "app1", "", "refresh-token", 1, "", 1, AuthRequest{Scope: "openid"})
	if err != nil {
		t.Fatal(err)
	}
	if got := int(time.Until(accessExpiry).Seconds()); got < 590 || got > 600 {
		t.Fatalf("returned access expiry = %ds, want ~600（必须与 access TTL 同源）", got)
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
