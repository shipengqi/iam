package oidc

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
)

// 租户策略必须真正决定签发结果：access 寿命进 JWT 与 ExpiresIn，
// refresh 寿命进轮换记录。任何一处仍读进程级默认值，这里都会失败。
func TestIssueTokensUsesTenantTokenPolicy(t *testing.T) {
	flow, store, km := tokenPolicyFlow(t, domain.TokenPolicy{
		AccessTTLSeconds: 600, RefreshTTLSeconds: 172800,
	})
	ctx := WithAuthRequest(context.Background(), AuthRequest{
		TenantID: "t_1", ClientID: "app1", Scope: "openid profile",
		Resource: UserinfoAudience, RedirectURI: "https://app.com/cb",
	})

	resp, err := flow.issueTokens(ctx, "u1", "t_1", "app1", "sid-1", "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	if resp.ExpiresIn != 600 {
		t.Fatalf("ExpiresIn = %d, want 600（必须来自租户策略）", resp.ExpiresIn)
	}
	access, err := km.VerifyToken(ctx, resp.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if got := access.Expires - access.IssuedAt; got != 600 {
		t.Fatalf("access ttl = %d, want 600", got)
	}
	// id_token 是固定寿命，不能被租户策略带跑。
	idToken, err := km.VerifyIDToken(ctx, resp.IDToken, "app1")
	if err != nil {
		t.Fatal(err)
	}
	if got := idToken.Expires - idToken.IssuedAt; got != int64((15 * time.Minute).Seconds()) {
		t.Fatalf("id_token ttl = %d, want 900（固定值）", got)
	}

	rec, err := store.inspectRecord(ctx, resp.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	left := time.Until(rec.ExpiresAt)
	if left < 172790*time.Second || left > 172800*time.Second {
		t.Fatalf("refresh lifetime = %v, want ~48h（必须来自租户策略）", left)
	}
}

// 刷新时 access 取「当前」策略，refresh 沿用原记录的绝对到期时间：
// 改短 access 立刻对新签发的 token 生效，而调长 refresh 不会给已存在的
// 轮换链续命——这是配置语义与安全边界的交汇点。
func TestRefreshUsesCurrentAccessTTLAndKeepsFamilyExpiry(t *testing.T) {
	stub := tenantadmission.NewStubAdmission()
	flow, store, _ := tokenPolicyFlowWithStub(t, stub, domain.TokenPolicy{
		AccessTTLSeconds: 600, RefreshTTLSeconds: 172800,
	})
	ctx := flowTestContext("t_1", "app1")

	first, err := flow.issueTokens(ctx, "u1", "t_1", "app1", "sid-1", "nonce-1")
	if err != nil {
		t.Fatal(err)
	}
	firstRec, err := store.inspectRecord(ctx, first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}

	// 管理员把 access 调到 20 分钟、refresh 调到 30 天。
	stub.SetAdmitted(tenantadmission.NewAdmission(tokenPolicyConfig(domain.TokenPolicy{
		AccessTTLSeconds: 1200, RefreshTTLSeconds: domain.MaxRefreshTTLSeconds,
	}), "", 4))

	second, err := flow.Refresh(ctx, first.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	// 刷新响应会按 access 的绝对到期时间回算 ExpiresIn（截断到秒），
	// 因此断言落在 1200 附近的区间，而不是精确相等。
	if second.ExpiresIn < 1190 || second.ExpiresIn > 1200 {
		t.Fatalf("refreshed ExpiresIn = %d, want ~1200（新策略生效）", second.ExpiresIn)
	}
	secondRec, err := store.inspectRecord(ctx, second.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if !secondRec.ExpiresAt.Equal(firstRec.ExpiresAt) {
		t.Fatalf("rotated family expiry = %v, want original %v（不得续期）", secondRec.ExpiresAt, firstRec.ExpiresAt)
	}
}

func tokenPolicyConfig(policy domain.TokenPolicy) domain.TenantConfig {
	cfg := domain.DefaultTenantConfig()
	cfg.Auth.Token = policy
	return cfg
}

func tokenPolicyFlow(t *testing.T, policy domain.TokenPolicy) (*Flow, *MemoryRefreshStore, *KeyManager) {
	t.Helper()
	return tokenPolicyFlowWithStub(t, tenantadmission.NewStubAdmission(), policy)
}

func tokenPolicyFlowWithStub(t *testing.T, stub *tenantadmission.StubAdmission, policy domain.TokenPolicy) (*Flow, *MemoryRefreshStore, *KeyManager) {
	t.Helper()
	km := NewKeyManager("https://auth.example.com", NewTestGate(nil, nil, nil, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	stub.SetAdmitted(tenantadmission.NewAdmission(tokenPolicyConfig(policy), "", 3))
	store := NewMemoryRefreshStore()
	return NewFlow(NewMemoryCodeStore(), store, km, stub, flowTestClients{}), store, km
}
