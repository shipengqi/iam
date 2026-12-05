package oidc_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/redis/go-redis/v9"
)

func newSigningKeys(t *testing.T, store oidc.RevocationStore) *oidc.KeyManager {
	t.Helper()
	km := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, store, ""))
	if _, err := km.GenerateKey(""); err != nil {
		t.Fatal(err)
	}
	return km
}

func TestTokenCarriesJTIAndSessionID(t *testing.T) {
	km := newSigningKeys(t, nil)
	token, err := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: "sess_1", Audience: "app1",
	}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := km.VerifyToken(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.JTI == "" {
		t.Fatal("missing jti claim")
	}
	if claims.SessionID != "sess_1" {
		t.Fatalf("sid = %q", claims.SessionID)
	}
	other, err := km.Sign(oidc.TokenClaims{Subject: "u1", TenantID: "t_1"}, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	otherClaims, err := km.VerifyToken(context.Background(), other)
	if err != nil {
		t.Fatal(err)
	}
	if otherClaims.JTI == claims.JTI {
		t.Fatal("jti should be unique per token")
	}
}

func TestRevokeJTIOnlyInvalidatesThatToken(t *testing.T) {
	ctx := context.Background()
	store := oidc.NewMemoryRevocationStore()
	km := newSigningKeys(t, store)

	first, _ := km.Sign(oidc.TokenClaims{Subject: "u1", TenantID: "t_1"}, 15*time.Minute)
	second, _ := km.Sign(oidc.TokenClaims{Subject: "u1", TenantID: "t_1"}, 15*time.Minute)
	claims, err := km.VerifyToken(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeJTI(ctx, claims.JTI, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := km.VerifyToken(ctx, first); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("first token err = %v, want ErrTokenRevoked", err)
	}
	if _, err := km.VerifyToken(ctx, second); err != nil {
		t.Fatalf("second token unexpectedly revoked: %v", err)
	}
}

func TestScopedRevocationMarkers(t *testing.T) {
	ctx := context.Background()
	store := oidc.NewMemoryRevocationStore()
	km := newSigningKeys(t, store)
	now := time.Now()

	old, _ := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: "sess_1", IssuedAt: now.Unix(),
	}, 15*time.Minute)
	if err := store.RevokeSession(ctx, "t_1", "sess_1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := km.VerifyToken(ctx, old); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("revoked session token err = %v", err)
	}
	// 同一被退出会话不得再签发新 token：门禁在签发入口就关闭该上下文，
	// 不再用秒级 iat 猜新旧。
	if _, err := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: "sess_1", IssuedAt: now.Add(time.Second).Unix(),
	}, 15*time.Minute); !errors.Is(err, credentialgate.ErrDenied) {
		t.Fatalf("revoked session must be denied at signing, err = %v", err)
	}
	// 其他独立会话不受影响。
	other, _ := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: "sess_2", IssuedAt: now.Unix(),
	}, 15*time.Minute)
	if _, err := km.VerifyToken(ctx, other); err != nil {
		t.Fatalf("independent session must remain valid: %v", err)
	}

	// Family 范围同样是显式标记，不按 UserID 合并。
	if err := store.RevokeFamily(ctx, "t_1", "family_a", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", FamilyID: "family_a", IssuedAt: now.Unix(),
	}, 15*time.Minute); !errors.Is(err, credentialgate.ErrDenied) {
		t.Fatalf("revoked family must be denied at signing, err = %v", err)
	}
	otherFamily, _ := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", FamilyID: "family_b", IssuedAt: now.Unix(),
	}, 15*time.Minute)
	if _, err := km.VerifyToken(ctx, otherFamily); err != nil {
		t.Fatalf("independent family must remain valid: %v", err)
	}

	// 用户标记只是审计/加速副本；全局作废由 credential_version 的权威检查承担。
	if err := store.RevokeUser(ctx, "t_1", "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	revoked, err := store.IsRevoked(ctx, oidc.TokenClaims{Subject: "u1", TenantID: "t_1"})
	if err != nil || revoked {
		t.Fatalf("user marker must not be used for time-based global revocation: revoked=%v err=%v", revoked, err)
	}
}

func TestRedisRevocationStoreIntegration(t *testing.T) {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("set TEST_REDIS_ADDR to run Redis revocation integration test")
	}
	ctx := context.Background()
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = rdb.Close() })
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Skipf("redis unavailable: %v", err)
	}

	store := oidc.NewRedisRevocationStore(rdb)
	km := newSigningKeys(t, store)
	now := time.Now()
	token, _ := km.Sign(oidc.TokenClaims{
		Subject: "u_rev", TenantID: "t_rev", SessionID: "s_rev", IssuedAt: now.Unix(),
	}, 15*time.Minute)
	claims, err := km.VerifyToken(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeJTI(ctx, claims.JTI, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := km.VerifyToken(ctx, token); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("redis jti revocation err = %v", err)
	}

	// sid/user 级撤销：时间点语义与内存实现一致。
	store2 := oidc.NewRedisRevocationStore(rdb)
	km2 := newSigningKeys(t, store2)
	sessToken, _ := km2.Sign(oidc.TokenClaims{
		Subject: "u_rev2", TenantID: "t_rev", SessionID: "s_rev2", IssuedAt: now.Unix(),
	}, 15*time.Minute)
	if err := store2.RevokeSession(ctx, "t_rev", "s_rev2", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := km2.VerifyToken(ctx, sessToken); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("redis sid revocation err = %v", err)
	}
	// 与内存版一致：被撤销会话在签发入口即关闭，不按秒级 iat 猜新旧。
	if _, err := km2.Sign(oidc.TokenClaims{
		Subject: "u_rev2", TenantID: "t_rev", SessionID: "s_rev2", IssuedAt: now.Add(time.Second).Unix(),
	}, 15*time.Minute); !errors.Is(err, credentialgate.ErrDenied) {
		t.Fatalf("revoked session must be denied at signing, err = %v", err)
	}
	// 其他独立会话不受影响。
	other, err := km2.Sign(oidc.TokenClaims{
		Subject: "u_rev2", TenantID: "t_rev", SessionID: "s_rev2_other", IssuedAt: now.Unix(),
	}, 15*time.Minute)
	if err != nil {
		t.Fatalf("independent session signing: %v", err)
	}
	if _, err := km2.VerifyToken(ctx, other); err != nil {
		t.Fatalf("independent session must remain valid: %v", err)
	}
}

// TestRevocationStoreNilIsFailClosed 证明「未启用撤销存储仍返回成功」的伪成功分支已删除。
func TestRevocationStoreNilIsFailClosed(t *testing.T) {
	ctx := context.Background()
	var redisStore *oidc.RedisRevocationStore
	var memoryStore *oidc.MemoryRevocationStore
	for _, store := range []oidc.RevocationStore{redisStore, memoryStore} {
		if err := store.RevokeUser(ctx, "t1", "u1", 0); !errors.Is(err, oidc.ErrRevocationUnavailable) {
			t.Fatalf("nil store RevokeUser = %v, want ErrRevocationUnavailable", err)
		}
		if err := store.RevokeSession(ctx, "t1", "s1", 0); !errors.Is(err, oidc.ErrRevocationUnavailable) {
			t.Fatalf("nil store RevokeSession = %v", err)
		}
		if err := store.RevokeJTI(ctx, "j1", 0); !errors.Is(err, oidc.ErrRevocationUnavailable) {
			t.Fatalf("nil store RevokeJTI = %v", err)
		}
		if revoked, err := store.IsRevoked(ctx, oidc.TokenClaims{TenantID: "t1", Subject: "u1"}); !errors.Is(err, oidc.ErrRevocationUnavailable) || revoked {
			t.Fatalf("nil store IsRevoked = %v/%v, want unavailable", revoked, err)
		}
	}
}
