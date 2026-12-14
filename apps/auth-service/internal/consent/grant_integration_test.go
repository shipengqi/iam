package consent_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/consent"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// AUTH-27 回归：并发同意提交必须串行合并到同一条 active 授权上。
// 未加主体行锁时，多个事务同时读到「无 active」后各自插入，唯一索引把其中
// 一部分变成写失败（接口 500），另一部分把对方的增量 scope 覆盖掉。
func TestGormGrantSerializesConcurrentSubmissions(t *testing.T) {
	gdb := consentDB(t)
	createTenantUser(t, gdb, "t_consent_race", "u_consent_race")
	svc := consent.New(consent.NewGormStore(db.New(gdb)))
	ctx := context.Background()

	requested := []string{"openid", "profile", "email", "phone", "address", "groups", "roles", "offline_access"}
	var wg sync.WaitGroup
	errs := make(chan error, len(requested))
	for _, scope := range requested {
		wg.Add(1)
		go func(scope string) {
			defer wg.Done()
			errs <- svc.Grant(ctx, "t_consent_race", "u_consent_race", "app_race", scope)
		}(scope)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent grant must not fail: %v", err)
		}
	}

	grant, err := svc.Active(ctx, "t_consent_race", "u_consent_race", "app_race")
	if err != nil {
		t.Fatalf("Active after concurrent grants: %v", err)
	}
	if !consent.Satisfied(grant, strings.Join(requested, " ")) {
		t.Fatalf("lost incremental scopes: %q", grant.Scopes)
	}
	if grant.Version != int64(len(requested)) {
		t.Fatalf("version = %d, want %d", grant.Version, len(requested))
	}

	var active int64
	if err := gdb.Raw(
		"SELECT COUNT(*) FROM oauth_grants WHERE tenant_id = ? AND user_id = ? AND client_id = ? AND revoked_at IS NULL",
		"t_consent_race", "u_consent_race", "app_race").Scan(&active).Error; err != nil {
		t.Fatal(err)
	}
	if active != 1 {
		t.Fatalf("active grant rows = %d, want 1", active)
	}
}

// 主体不存在时不写悬空同意记录：锁主体行拿不到行，授权必须失败。
func TestGormGrantRejectsUnknownSubject(t *testing.T) {
	gdb := consentDB(t)
	createTenantUser(t, gdb, "t_consent_nosubject", "u_consent_nosubject")
	svc := consent.New(consent.NewGormStore(db.New(gdb)))

	if err := svc.Grant(context.Background(), "t_consent_nosubject", "u_missing", "app1", "openid"); err == nil {
		t.Fatal("grant for unknown subject must fail")
	}
	var rows int64
	if err := gdb.Raw("SELECT COUNT(*) FROM oauth_grants WHERE tenant_id = ?", "t_consent_nosubject").
		Scan(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if rows != 0 {
		t.Fatalf("unknown subject left %d grant rows", rows)
	}
}

// 跨租户账本隔离：授权不能从另一个租户读到，也不能被其撤销。
func TestGormGrantIsTenantScoped(t *testing.T) {
	gdb := consentDB(t)
	createTenantUser(t, gdb, "t_consent_a", "u_consent_a")
	createTenantUser(t, gdb, "t_consent_b", "u_consent_b")
	svc := consent.New(consent.NewGormStore(db.New(gdb)))
	ctx := context.Background()

	if err := svc.Grant(ctx, "t_consent_a", "u_consent_a", "app1", "openid email"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Active(ctx, "t_consent_a", "u_consent_a", "app1"); err != nil {
		t.Fatalf("own tenant grant: %v", err)
	}
	if _, err := svc.Active(ctx, "t_consent_b", "u_consent_a", "app1"); !errors.Is(err, consent.ErrNoGrant) {
		t.Fatalf("cross-tenant read = %v, want ErrNoGrant", err)
	}
	if err := svc.Revoke(ctx, "t_consent_b", "u_consent_a", "app1"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Active(ctx, "t_consent_a", "u_consent_a", "app1"); err != nil {
		t.Fatalf("cross-tenant revoke must not touch the grant: %v", err)
	}
}

// consentDB 打开已迁移的验证库；TEST_PG_DSN 未设置时跳过。
func consentDB(t *testing.T) *gorm.DB {
	t.Helper()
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
	t.Cleanup(func() { _ = sqlDB.Close() })
	return gdb
}

// createTenantUser 建一套独立租户 + 一个 active 用户，并在用完后清掉自己写的行。
func createTenantUser(t *testing.T, gdb *gorm.DB, tenantID, userID string) {
	t.Helper()
	cleanup := func() {
		for _, table := range []string{"oauth_grants", "users"} {
			if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", tenantID).Error; err != nil {
				t.Errorf("cleanup %s: %v", table, err)
			}
		}
		if err := gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error; err != nil {
			t.Errorf("cleanup tenant: %v", err)
		}
	}
	cleanup()
	t.Cleanup(cleanup)

	now := time.Now().UTC()
	authJSON, pwJSON, loginJSON, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&domain.Tenant{
		ID: tenantID, Code: tenantID, Name: tenantID, Status: "active",
		AuthPolicy: authJSON, PasswordPolicy: pwJSON, LoginPolicy: loginJSON,
		PolicyVersion: 1, CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("create tenant fixture: %v", err)
	}
	if err := gdb.Create(&domain.User{
		ID: userID, TenantID: tenantID, Username: userID,
		PasswordHash: "test-password-hash", Status: domain.AccountActive,
	}).Error; err != nil {
		t.Fatalf("create user fixture: %v", err)
	}
}
