package seed_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/seed"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"gorm.io/gorm"
)

func testStore(t *testing.T) (*db.Store, *gorm.DB, func()) {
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
	return db.New(gdb), gdb, func() { _ = sqlDB.Close() }
}

func uniqueSeed(prefix string) *seed.File {
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	code := prefix + suffix
	return &seed.File{
		Tenants: []seed.Tenant{{ID: "seed_t_" + suffix, Code: code, Name: "seed tenant"}},
		Roles: []seed.Role{
			{Tenant: code, ID: "seed_r_admin_" + suffix, Code: "admin", Name: "Admin"},
			{Tenant: code, ID: "seed_r_super_" + suffix, Code: "superadmin", Name: "Super"},
		},
		Users: []seed.User{{
			Tenant: code, ID: "seed_u_" + suffix, Username: "seedadmin_" + suffix,
			PasswordBcrypt: "$2a$12$DssJ/rz2sINc41T1c2P7UOfDr4UdHUYkT.V/LBJRZd1ONxXS6Njcu",
		}},
		RoleBindings: []seed.RoleBinding{{Tenant: code, User: "seedadmin_" + suffix, Role: "superadmin"}},
	}
}

func cleanupSeed(t *testing.T, gdb *gorm.DB, f *seed.File) {
	t.Helper()
	code := f.Tenants[0].Code
	ctx := domain.WithSystemCall(context.Background())
	_ = gdb.WithContext(ctx).Exec(`DELETE FROM role_bindings WHERE tenant_id IN (SELECT id FROM tenants WHERE code = ?)`, code).Error
	_ = gdb.WithContext(ctx).Exec(`DELETE FROM role_permissions WHERE tenant_id IN (SELECT id FROM tenants WHERE code = ?)`, code).Error
	_ = gdb.WithContext(ctx).Exec(`DELETE FROM permissions WHERE tenant_id IN (SELECT id FROM tenants WHERE code = ?)`, code).Error
	_ = gdb.WithContext(ctx).Exec(`DELETE FROM roles WHERE tenant_id IN (SELECT id FROM tenants WHERE code = ?)`, code).Error
	_ = gdb.WithContext(ctx).Exec(`DELETE FROM users WHERE tenant_id IN (SELECT id FROM tenants WHERE code = ?)`, code).Error
	_ = gdb.WithContext(ctx).Exec(`DELETE FROM apps WHERE tenant_id IN (SELECT id FROM tenants WHERE code = ?)`, code).Error
	_ = gdb.WithContext(ctx).Exec(`DELETE FROM orgs WHERE tenant_id IN (SELECT id FROM tenants WHERE code = ?)`, code).Error
	_ = gdb.WithContext(ctx).Exec(`DELETE FROM tenants WHERE code = ?`, code).Error
}

func TestSeedApplyIsIdempotent(t *testing.T) {
	store, gdb, done := testStore(t)
	defer done()

	f := uniqueSeed("idem_")
	defer cleanupSeed(t, gdb, f)

	first, err := seed.Apply(context.Background(), store, f)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if first.Tenants != 1 || first.Roles != 2 || first.Users != 1 || first.RoleBindings != 1 {
		t.Fatalf("first apply result = %+v", first)
	}
	second, err := seed.Apply(context.Background(), store, f)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if second != (seed.Result{}) {
		t.Fatalf("second apply must create nothing, got %+v", second)
	}
}

// TestSeedIdempotentWhenIDsOmitted 覆盖省略 id 的 seed 重启场景：首次自动生成的
// UUID 必须在第二次 apply 时从库里回读，而不是重新生成随机 UUID 污染映射。
// 回归点：此前先写映射再 continue，第二次 apply 会用不存在的 tenant/role/org ID
// 探测并插入孤儿 role_binding，且各集合计数不为零。
func TestSeedIdempotentWhenIDsOmitted(t *testing.T) {
	store, gdb, done := testStore(t)
	defer done()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	code := "noid_" + suffix
	f := &seed.File{
		Tenants:     []seed.Tenant{{Code: code, Name: "NoID tenant"}},
		Orgs:        []seed.Org{{Tenant: code, Code: "team", Name: "Team"}},
		Roles:       []seed.Role{{Tenant: code, Code: "viewer", Name: "Viewer"}},
		Permissions: []seed.Permission{{Tenant: code, Code: "users:read", Resource: "users", Action: "read"}},
		Users: []seed.User{{
			Tenant: code, Username: "noid_" + suffix,
			PasswordBcrypt: "$2a$12$DssJ/rz2sINc41T1c2P7UOfDr4UdHUYkT.V/LBJRZd1ONxXS6Njcu",
		}},
		RoleBindings:    []seed.RoleBinding{{Tenant: code, Org: "team", User: "noid_" + suffix, Role: "viewer"}},
		RolePermissions: []seed.RolePermission{{Tenant: code, Role: "viewer", Permission: "users:read"}},
	}
	defer cleanupSeed(t, gdb, f)

	first, err := seed.Apply(context.Background(), store, f)
	if err != nil {
		t.Fatalf("first apply: %v", err)
	}
	if first.Tenants != 1 || first.Orgs != 1 || first.Roles != 1 || first.Permissions != 1 ||
		first.Users != 1 || first.RoleBindings != 1 || first.RolePermissions != 1 {
		t.Fatalf("first apply must create all entities, got %+v", first)
	}

	second, err := seed.Apply(context.Background(), store, f)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if second != (seed.Result{}) {
		t.Fatalf("second apply (ids omitted) must create nothing, got %+v", second)
	}

	// 绑定必须只有一条，且指向真实存在的 role/org（无孤儿行）。
	ctx := domain.WithSystemCall(context.Background())
	var bindings int64
	if err := gdb.WithContext(ctx).Model(&domain.RoleBinding{}).
		Where("tenant_id IN (SELECT id FROM tenants WHERE code = ?)", code).Count(&bindings).Error; err != nil {
		t.Fatal(err)
	}
	if bindings != 1 {
		t.Fatalf("role_bindings = %d, want 1 (no orphan insert on re-apply)", bindings)
	}
}

func TestSeedRollsBackOnBadReference(t *testing.T) {
	store, gdb, done := testStore(t)
	defer done()

	f := uniqueSeed("rb_")
	defer cleanupSeed(t, gdb, f)
	// 绑定引用不存在的角色：整个事务必须回滚，租户/角色/用户都不应留下。
	f.RoleBindings[0].Role = "no_such_role"

	_, err := seed.Apply(context.Background(), store, f)
	if err == nil || !strings.Contains(err.Error(), "not seeded earlier") {
		t.Fatalf("want bad reference error, got %v", err)
	}
	ctx := domain.WithSystemCall(context.Background())
	var count int64
	if err := gdb.WithContext(ctx).Model(&domain.Tenant{}).Where("code = ?", f.Tenants[0].Code).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("tenant leaked after rollback: %d", count)
	}
}

func TestLoadFromFileRejectsMissingPassword(t *testing.T) {
	path := t.TempDir() + "/seed.json"
	body := `{"users":[{"tenant":"t","username":"u"}]}`
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.LoadFromFile(path); err == nil || !strings.Contains(err.Error(), "password_bcrypt") {
		t.Fatalf("want password validation error, got %v", err)
	}
}

// TestSeedPlaintextPasswordUsesCost12 明文种子密码必须按 §12 基线 bcrypt cost 12 哈希。
func TestSeedPlaintextPasswordUsesCost12(t *testing.T) {
	store, gdb, done := testStore(t)
	defer done()
	f := uniqueSeed("cost_")
	f.Users[0].Password = "PlaintextForSeed123!"
	f.Users[0].PasswordBcrypt = ""
	defer cleanupSeed(t, gdb, f)

	if _, err := seed.Apply(context.Background(), store, f); err != nil {
		t.Fatalf("apply: %v", err)
	}
	ctx := domain.WithSystemCall(context.Background())
	var hash string
	if err := gdb.WithContext(ctx).Model(&domain.User{}).
		Where("tenant_id IN (SELECT id FROM tenants WHERE code = ?) AND username = ?", f.Tenants[0].Code, f.Users[0].Username).
		Select("password_hash").Scan(&hash).Error; err != nil || hash == "" {
		t.Fatalf("read hash: %v / %q", err, hash)
	}
	cost, err := passwordhash.Default().Cost(hash)
	if err != nil {
		t.Fatalf("password hash cost: %v", err)
	}
	if cost != 12 {
		t.Fatalf("bcrypt cost = %d, want 12 (SECURITY baseline)", cost)
	}
}

// TestSeedRegistersOIDCClient console-web 作为 RP 需要注册 client + redirect_uri
// 才能走授权码流程；重复 apply 幂等不覆盖。
func TestSeedRegistersOIDCClient(t *testing.T) {
	store, gdb, done := testStore(t)
	defer done()
	f := uniqueSeed("app_")
	code := f.Tenants[0].Code
	f.Apps = []seed.App{{
		Tenant: code, ID: "seed_app_console", ClientID: "console", Name: "Console",
		RedirectURIs: []string{"http://localhost:5174/"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
	}}
	defer cleanupSeed(t, gdb, f)

	first, err := seed.Apply(context.Background(), store, f)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if first.Apps != 1 {
		t.Fatalf("created apps = %d, want 1", first.Apps)
	}
	var redirects string
	ctx := domain.WithSystemCall(context.Background())
	if err := gdb.WithContext(ctx).Model(&domain.App{}).
		Where("client_id = ? AND tenant_id IN (SELECT id FROM tenants WHERE code = ?)", "console", code).
		Select("redirect_uris").Scan(&redirects).Error; err != nil {
		t.Fatalf("read app: %v", err)
	}
	if !strings.Contains(redirects, "http://localhost:5174/") {
		t.Fatalf("redirect_uris = %s", redirects)
	}

	// 幂等：第二次 apply 不重复建 client。
	second, err := seed.Apply(context.Background(), store, f)
	if err != nil {
		t.Fatalf("second apply: %v", err)
	}
	if second.Apps != 0 {
		t.Fatalf("second apply created %d apps, want 0 (idempotent)", second.Apps)
	}
}

// TestExampleSeedGrantsConsoleAdmin guards the bootstrap path that makes the
// console usable after B2 removed the legacy superadmin bypass. The example
// admin must have a validated tenant binding and a permission that matches
// every tenant-scoped console route; platform tenant routes stay independent.
func TestExampleSeedGrantsConsoleAdmin(t *testing.T) {
	path := filepath.Join("..", "..", "..", "..", "configs", "seed.example.json")
	f, err := seed.LoadFromFile(path)
	if err != nil {
		t.Fatalf("load example seed: %v", err)
	}

	var adminScope string
	for _, role := range f.Roles {
		if role.Tenant == "bootstrap" && role.Code == "admin" {
			adminScope = role.ScopeType
		}
	}
	if adminScope != "tenant" {
		t.Fatalf("admin role scope = %q, want tenant", adminScope)
	}

	hasBinding := false
	for _, binding := range f.RoleBindings {
		if binding.Tenant == "bootstrap" && binding.User == "admin" && binding.Role == "admin" && binding.Org == "" && !binding.Inherit {
			hasBinding = true
		}
	}
	if !hasBinding {
		t.Fatal("example seed must bind admin to the tenant-scoped admin role")
	}

	consolePermission := ""
	for _, permission := range f.Permissions {
		if permission.Tenant == "bootstrap" && permission.Resource == "/api/v1/*" && permission.Action == "*" {
			consolePermission = permission.Code
		}
	}
	if consolePermission == "" {
		t.Fatal("example seed must grant a wildcard tenant-console permission")
	}

	hasGrant := false
	for _, grant := range f.RolePermissions {
		if grant.Tenant == "bootstrap" && grant.Role == "admin" && grant.Permission == consolePermission {
			hasGrant = true
		}
	}
	if !hasGrant {
		t.Fatalf("admin role must be granted %q", consolePermission)
	}
}
