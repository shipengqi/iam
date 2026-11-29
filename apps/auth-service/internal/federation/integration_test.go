package federation

import (
	"context"
	"os"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// 真实 Postgres 验证 ProviderStore 与 JIT 建号/绑定；TEST_PG_DSN 未设置时跳过。
func TestGormFederationIntegration(t *testing.T) {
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
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM identities WHERE provider = 'int-test'`).Error
		_ = gdb.Exec(`DELETE FROM users WHERE email = 'int-federation@example.com' AND tenant_id = 't_test'`).Error
		_ = gdb.Exec(`DELETE FROM identity_providers WHERE id = 'idp_int_test'`).Error
	}
	cleanup()
	defer cleanup()

	store := db.New(gdb)
	provider := &domain.IdentityProvider{
		ID: "idp_int_test", TenantID: "t_test", Key: "int-test", Type: "oidc", Name: "Integration",
		Config: `{"jit_provisioning":true,"link_by_email":true,"oidc":{"issuer":"https://example.com","client_id":"x"}}`,
		Status: "active",
	}
	seedSpec, err := db.System("test-seed")
	if err != nil {
		t.Fatalf("seed spec: %v", err)
	}
	seed, err := store.Query(context.Background(), seedSpec)
	if err != nil {
		t.Fatalf("seed handle: %v", err)
	}
	if err := seed.Create(provider).Error; err != nil {
		t.Fatalf("create provider: %v", err)
	}
	got, err := NewGormProviderStore(store).Get(context.Background(), "t_test", "int-test")
	if err != nil || got.Type != "oidc" {
		t.Fatalf("get provider: %+v %v", got, err)
	}

	cfg, err := domain.ParseIdPConfig(provider.Config)
	if err != nil {
		t.Fatal(err)
	}
	ident := &domain.FederatedIdentity{
		Subject: "int-subject-1", Email: "int-federation@example.com",
		DisplayName: "Integration User", Claims: map[string]string{"sub": "int-subject-1"},
	}
	user, err := NewGormUserResolver(store).Resolve(context.Background(), "t_test", "int-test", ident, cfg)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if user.ID == "" || user.Email != ident.Email {
		t.Fatalf("unexpected user: %+v", user)
	}
	// 第二次解析同一外部身份应命中 identities 绑定，不重复建号。
	again, err := NewGormUserResolver(store).Resolve(context.Background(), "t_test", "int-test", ident, cfg)
	if err != nil || again.ID != user.ID {
		t.Fatalf("resolve again: %+v %v", again, err)
	}
}
