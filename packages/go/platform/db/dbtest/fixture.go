// Package dbtest builds isolated fixtures in an already SQL-migrated B1 database.
package dbtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
	"os"
	"testing"
)

func New(t *testing.T) (*gorm.DB, context.Context, string, string) {
	t.Helper()
	dsn := os.Getenv("B1_DB_DSN")
	if dsn == "" {
		t.Skip("B1_DB_DSN is required for real SQL migration tests")
	}
	driver := os.Getenv("B1_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal("cannot connect to B1 verification database")
	}
	gdb.Logger = logger.Default.LogMode(logger.Silent)
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	tid := "b1_" + hex.EncodeToString(b)
	uid := "u_" + hex.EncodeToString(b)
	ctx := domain.WithTenant(context.Background(), tid)
	tenant := domain.Tenant{ID: tid, Code: tid, Name: "B1 fixture", AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}"}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatal("create B1 tenant fixture: schema must be migrated")
	}
	t.Cleanup(func() {
		if err := gdb.Model(&domain.User{}).Where("tenant_id = ?", tid).Update("primary_membership_id", nil).Error; err != nil {
			t.Error("clear primary fixture failed")
		}
		for _, table := range []string{"audit_checkpoints", "delivery_records", "consumer_receipts", "audit_chain_heads", "outbox_events", "operation_records", "audit_logs", "webhooks", "role_delegations", "role_bindings", "recovery_codes", "recovery_batches", "webauthn_credentials", "authenticators", "user_orgs", "role_permissions", "roles", "permissions", "identities", "identity_providers", "users", "orgs", "group_role_bindings", "scim_group_members", "scim_groups"} {
			switch table {
			case "audit_checkpoints", "delivery_records", "consumer_receipts", "audit_chain_heads", "outbox_events", "operation_records", "group_role_bindings", "scim_group_members", "scim_groups":
				if !gdb.Migrator().HasTable(table) {
					continue
				}
			}
			if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", tid).Error; err != nil {
				t.Errorf("fixture cleanup %s failed", table)
			}
		}
		if err := gdb.Exec("DELETE FROM tenants WHERE id = ?", tid).Error; err != nil {
			t.Error("tenant fixture cleanup failed")
		}
		sqlDB, _ := gdb.DB()
		_ = sqlDB.Close()
	})
	user := domain.User{ID: uid, TenantID: tid, Username: uid, PasswordHash: "test-password-hash", Status: domain.AccountActive}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatal("create B1 user fixture failed")
	}
	return gdb, ctx, tid, uid
}
