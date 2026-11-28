package webauthn

import (
	"context"
	"crypto/rand"
	"os"
	"testing"

	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// 真实 Postgres 仓储验证：TEST_PG_DSN 设置时才运行，沿用现有 t_test 租户与用户。
func TestGormCredentialStoreIntegration(t *testing.T) {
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
	store := db.New(gdb)
	var userID string
	if err := gdb.Raw("SELECT id FROM users WHERE tenant_id = ? LIMIT 1", "t_test").Scan(&userID).Error; err != nil || userID == "" {
		t.Fatalf("no test user: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	creds := NewGormCredentialStore(store)
	ctx := context.Background()
	cred := lib.Credential{ID: credID, PublicKey: []byte("test-public-key")}
	if err := creds.Save(ctx, "t_test", userID, &cred); err != nil {
		t.Fatalf("Save: %v", err)
	}
	defer func() { _ = creds.Delete(ctx, "t_test", userID, credID) }()

	exists, err := creds.Exists(ctx, "t_test", credID)
	if err != nil || !exists {
		t.Fatalf("Exists: %v %v", exists, err)
	}
	exists, err = creds.Exists(ctx, "t_other", credID)
	if err != nil || exists {
		t.Fatalf("cross-tenant Exists: %v %v", exists, err)
	}
	list, err := creds.List(ctx, "t_test", userID)
	if err != nil || len(list) == 0 {
		t.Fatalf("List: %d %v", len(list), err)
	}
	if err := creds.Update(ctx, "t_test", userID, &list[0]); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if err := creds.Delete(ctx, "t_test", userID, credID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	exists, err = creds.Exists(ctx, "t_test", credID)
	if err != nil || exists {
		t.Fatalf("deleted credential still exists: %v %v", exists, err)
	}
}
