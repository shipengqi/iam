package repository_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

func TestSCIMTokenRepositoryIntegration(t *testing.T) {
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
	// Token 的 tenant_id / user_id 可能为外键列，确保被测租户存在。
	var tenantCount int64
	_ = gdb.Model(&domain.Tenant{}).Where("id = ?", "t_test").Count(&tenantCount).Error
	if tenantCount == 0 {
		now := time.Now().UTC()
		if err := gdb.Create(&domain.Tenant{
			ID: "t_test", Code: "scim-token-test", Name: "SCIM Token Test", Status: "active",
			AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
			CreatedAt: now, UpdatedAt: now,
		}).Error; err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	buf := make([]byte, 32)
	_, _ = rand.Read(buf)
	hash := hex.EncodeToString(buf)
	repo := repository.NewGormSCIMTokenRepository(db.New(gdb))
	token := &domain.SCIMToken{
		ID: "scimt_integration", TenantID: "t_test", Name: "integration",
		Prefix: "int", TokenHash: hash, CreatedAt: time.Now().UTC(),
	}
	_ = gdb.Exec(`DELETE FROM scim_tokens WHERE id = 'scimt_integration'`).Error
	defer func() { _ = gdb.Exec(`DELETE FROM scim_tokens WHERE id = 'scimt_integration'`).Error }()

	if err := repo.Create(context.Background(), token); err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := repo.GetByHash(context.Background(), hash)
	if err != nil || got.TenantID != "t_test" {
		t.Fatalf("get: %+v %v", got, err)
	}
	if err := repo.Touch(context.Background(), "t_test", token.ID); err != nil {
		t.Fatalf("touch: %v", err)
	}
	if err := repo.Revoke(context.Background(), "t_test", token.ID); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if _, err := repo.GetByHash(context.Background(), hash); err != repository.ErrNotFound {
		t.Fatalf("revoked token still visible: %v", err)
	}
}
