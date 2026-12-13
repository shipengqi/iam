package repository_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// 临时验证用例：确认 IdP 加密配置在真实 MySQL 的 JSON 列上可写、可读、可解密。
func TestMySQLIdPEncryptedConfigRoundTrip(t *testing.T) {
	dsn := os.Getenv("TEST_MYSQL_DSN")
	if dsn == "" {
		t.Skip("TEST_MYSQL_DSN not set")
	}
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	gdb, err := db.Open("mysql", dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	store := db.New(gdb)
	repo := repository.NewGormIdentityProviderRepository(store)
	if err := gdb.Exec("INSERT IGNORE INTO tenants (id, code, name, status, auth_policy, password_policy, login_policy, policy_version, created_at, updated_at) VALUES ('t_mysql_idp','mysql-idp','MySQL IdP','active','{}','{}','{}',1,NOW(6),NOW(6))").Error; err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	defer gdb.Exec("DELETE FROM identity_providers WHERE id = ?", "idp_mysql_1")

	ctx := domain.WithTenant(context.Background(), "t_mysql_idp")
	plain := `{"oidc":{"issuer":"https://idp.example.com","client_id":"cid","client_secret":"topsecret"}}`
	p := &domain.IdentityProvider{
		ID: "idp_mysql_1", TenantID: "t_mysql_idp", Key: "mysql-oidc",
		Type: "oidc", Name: "MySQL OIDC", Config: plain, Status: "active",
	}
	if err := repo.Create(ctx, p); err != nil {
		t.Fatalf("create with encryption enabled: %v", err)
	}

	var stored string
	if err := gdb.Raw("SELECT config FROM identity_providers WHERE id = ?", p.ID).Scan(&stored).Error; err != nil {
		t.Fatalf("read raw config: %v", err)
	}
	t.Logf("STORED_RAW=%s", stored)
	if !strings.HasPrefix(stored, `"enc:v1:`) {
		t.Fatalf("config is not a JSON string literal of ciphertext: %s", stored)
	}
	if strings.Contains(stored, "topsecret") {
		t.Fatalf("plaintext secret leaked into database: %s", stored)
	}
	var jsonType string
	if err := gdb.Raw("SELECT JSON_TYPE(config) FROM identity_providers WHERE id = ?", p.ID).Scan(&jsonType).Error; err != nil {
		t.Fatalf("JSON_TYPE: %v", err)
	}
	t.Logf("JSON_TYPE=%s", jsonType)

	got, err := repo.Get(ctx, p.Key)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Config != plain {
		t.Fatalf("roundtrip mismatch: got %s, want %s", got.Config, plain)
	}
	t.Log("MYSQL_IDP_ROUNDTRIP_OK")
}
