package repository_test

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// 在真实 PG 上验证 jsonb 列的写入/读出：加密后落库必须是合法 JSON，且读回明文。
func TestIdentityProviderRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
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

	var tenantCount int64
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", "t_idp").Count(&tenantCount).Error; err != nil {
		t.Fatal(err)
	}
	if tenantCount == 0 {
		now := time.Now().UTC()
		if err := gdb.Create(&domain.Tenant{
			ID: "t_idp", Code: "idp-repo-test", Name: "IdP Repo Test", Status: "active",
			AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
			CreatedAt: now, UpdatedAt: now,
		}).Error; err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM outbox_events WHERE tenant_id = 't_idp'`).Error
		_ = gdb.Exec(`DELETE FROM identity_providers WHERE tenant_id = 't_idp'`).Error
	}
	cleanup()
	defer cleanup()

	ctx := domain.WithTenant(context.Background(), "t_idp")
	repo := repository.NewGormIdentityProviderRepository(db.New(gdb))
	plain := `{"jit_provisioning":true,"oidc":{"issuer":"https://idp.example.com","client_id":"cid","client_secret":"topsecret"}}`
	provider := &domain.IdentityProvider{
		ID: "idp_integration", TenantID: "t_idp", Key: "corp", Type: "oidc", Name: "Corp",
		Config: plain, Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if err := repo.Create(ctx, provider); err != nil {
		t.Fatalf("create with encryption enabled: %v", err)
	}
	if provider.Config != plain {
		t.Fatalf("create must not mutate caller config: %q", provider.Config)
	}

	var stored string
	storedSQL := `SELECT config::text FROM identity_providers WHERE id = ?`
	if gdb.Dialector.Name() == "mysql" {
		storedSQL = `SELECT CAST(config AS CHAR) FROM identity_providers WHERE id = ?`
	}
	if err := gdb.Raw(storedSQL, provider.ID).Scan(&stored).Error; err != nil {
		t.Fatalf("read stored config: %v", err)
	}
	if !json.Valid([]byte(stored)) || strings.Contains(stored, "topsecret") {
		t.Fatalf("stored config must be valid JSON ciphertext, got %q", stored)
	}
	if decrypted, err := secret.Decrypt(stored); err != nil || decrypted != plain {
		t.Fatalf("stored ciphertext must decrypt to plaintext: %v", err)
	}

	got, err := repo.Get(ctx, "corp")
	if err != nil || got.Config != plain {
		t.Fatalf("get must return plaintext config: %+v %v", got, err)
	}
	list, err := repo.List(ctx)
	if err != nil || len(list) != 1 || list[0].Config != plain {
		t.Fatalf("list must return plaintext config: %+v %v", list, err)
	}

	updated := `{"jit_provisioning":true,"oidc":{"issuer":"https://idp2.example.com","client_id":"cid","client_secret":"rotated"}}`
	if err := repo.Update(ctx, "corp", "", updated, ""); err != nil {
		t.Fatalf("update: %v", err)
	}
	if err := gdb.Raw(storedSQL, provider.ID).Scan(&stored).Error; err != nil {
		t.Fatalf("read stored config: %v", err)
	}
	if decrypted, err := secret.Decrypt(stored); err != nil || decrypted != updated {
		t.Fatalf("updated ciphertext must decrypt to new plaintext: %q %v", decrypted, err)
	}
}
