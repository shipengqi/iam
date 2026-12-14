package webauthn

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"testing"
	"time"

	lib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// 真实 Postgres 仓储验证：TEST_PG_DSN 设置时才运行。用例自带租户与用户，
// 不依赖开发库里是否已有 t_test 数据。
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

	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantID := "t_wa_" + stamp
	userID := "u_wa_" + stamp
	tenant := domain.Tenant{
		ID: tenantID, Code: tenantID, Name: "webauthn integration",
		Status: domain.AccountActive, AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}",
	}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatalf("create tenant fixture: %v", err)
	}
	user := domain.User{
		ID: userID, TenantID: tenantID, Username: userID,
		PasswordHash: "fixture-hash", Status: domain.AccountActive,
	}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create user fixture: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM webauthn_credentials WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM users WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	})

	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	creds := NewGormCredentialStore(store)
	ctx := context.Background()
	cred := lib.Credential{ID: credID, PublicKey: []byte("test-public-key")}
	if err := creds.Save(ctx, tenantID, userID, &cred); err != nil {
		t.Fatalf("Save: %v", err)
	}
	defer func() { _ = creds.Delete(ctx, tenantID, userID, credID) }()

	exists, err := creds.Exists(ctx, tenantID, credID)
	if err != nil || !exists {
		t.Fatalf("Exists: %v %v", exists, err)
	}
	exists, err = creds.Exists(ctx, tenantID+"_other", credID)
	if err != nil || exists {
		t.Fatalf("cross-tenant Exists: %v %v", exists, err)
	}
	list, err := creds.List(ctx, tenantID, userID)
	if err != nil || len(list) == 0 {
		t.Fatalf("List: %d %v", len(list), err)
	}
	if err := creds.Update(ctx, tenantID, userID, &list[0]); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if err := creds.Delete(ctx, tenantID, userID, credID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	exists, err = creds.Exists(ctx, tenantID, credID)
	if err != nil || exists {
		t.Fatalf("deleted credential still exists: %v %v", exists, err)
	}
}
