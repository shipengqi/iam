package oidc_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/redis/go-redis/v9"
)

func newSigningKeys(t *testing.T, store oidc.RevocationStore) *oidc.KeyManager {
	t.Helper()
	km := oidc.NewKeyManager("https://auth.example.com")
	if _, err := km.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	km.SetRevocationStore(store)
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

func TestRevokeSessionAndUserRespectIssuedAt(t *testing.T) {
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
		t.Fatalf("old session token err = %v", err)
	}
	// 撤销后重新登录的新 token 不受影响。
	fresh, _ := km.Sign(oidc.TokenClaims{
		Subject: "u1", TenantID: "t_1", SessionID: "sess_1", IssuedAt: now.Add(time.Second).Unix(),
	}, 15*time.Minute)
	if _, err := km.VerifyToken(ctx, fresh); err != nil {
		t.Fatalf("fresh token should be valid: %v", err)
	}

	// 用户级撤销（改密/停用）覆盖没有 sid 的 token。
	noSID, _ := km.Sign(oidc.TokenClaims{Subject: "u1", TenantID: "t_1", IssuedAt: now.Unix()}, 15*time.Minute)
	if err := store.RevokeUser(ctx, "t_1", "u1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := km.VerifyToken(ctx, noSID); !errors.Is(err, oidc.ErrTokenRevoked) {
		t.Fatalf("revoked user token err = %v", err)
	}
	if _, err := km.VerifyToken(ctx, fresh); err != nil {
		t.Fatalf("fresh token should survive earlier user revocation: %v", err)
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
	fresh, _ := km2.Sign(oidc.TokenClaims{
		Subject: "u_rev2", TenantID: "t_rev", SessionID: "s_rev2", IssuedAt: now.Add(time.Second).Unix(),
	}, 15*time.Minute)
	if _, err := km2.VerifyToken(ctx, fresh); err != nil {
		t.Fatalf("fresh token after redis revocation: %v", err)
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
