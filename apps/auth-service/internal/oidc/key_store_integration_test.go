package oidc_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestGormKeyStoreCrossInstance 在真实 PG/MySQL 上验证两个独立 KeyManager
// 经同一 DB 共享 active key：A 签发 → B 验签通过；重启后不轮换。
func TestGormKeyStoreCrossInstance(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	store := oidc.NewGormKeyStore(db.New(gdb))
	ctx := context.Background()

	// 清理可能存在的历史密钥（测试独占表）。
	cleanup := func() {
		_ = gdb.Exec("DELETE FROM jwks_keys").Error
	}
	cleanup()
	defer cleanup()

	a := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	generated, err := oidc.EnsureActiveKey(ctx, a, store)
	if err != nil || generated == 0 {
		t.Fatalf("first ensure = %v / %v", generated, err)
	}
	kidA, _, err := a.CurrentKey("")
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Sign(oidc.TokenClaims{Subject: "u_cross", Audience: "app"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	// 模拟第二个实例（独立内存，只共享 DB）。
	b := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	generatedB, err := oidc.EnsureActiveKey(ctx, b, store)
	if err != nil || generatedB != 0 {
		t.Fatalf("second ensure = %v / %v, want loaded from DB", generatedB, err)
	}
	kidB, _, err := b.CurrentKey("")
	if err != nil {
		t.Fatal(err)
	}
	if kidA != kidB {
		t.Fatalf("kid mismatch across instances: A=%s B=%s", kidA, kidB)
	}
	claims, err := b.VerifyToken(ctx, token)
	if err != nil || claims.Subject != "u_cross" {
		t.Fatalf("B verify A token = %+v / %v", claims, err)
	}

	// 重新加载仍不轮换（重启稳定性）。
	c := oidc.NewKeyManager("https://auth.example.com", oidc.NewTestGate(nil, nil, nil, ""))
	generatedC, err := oidc.EnsureActiveKey(ctx, c, store)
	if err != nil || generatedC != 0 {
		t.Fatalf("third ensure = %v / %v, want loaded", generatedC, err)
	}
	kidC, _, _ := c.CurrentKey("")
	if kidC != kidA {
		t.Fatalf("key rotated on reload: %s -> %s", kidA, kidC)
	}
}
