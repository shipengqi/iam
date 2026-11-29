package policychange_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/policychange"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestBumpPolicyVersionAgainstDB 在真库验证原子递增与并发不丢失。
func TestBumpPolicyVersionAgainstDB(t *testing.T) {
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
	repo := repository.NewGormTenantRepository(db.New(gdb))
	ctx := domain.WithSystemCall(context.Background())

	id := "pc_bump_" + time.Now().Format("20060102150405.000")
	auth, pw, login, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	row := domain.Tenant{ID: id, Code: id, Name: "policy change probe", Status: "active",
		StorageMode: "shared", AuthPolicy: auth, PasswordPolicy: pw, LoginPolicy: login, PolicyVersion: 1}
	if err := repo.Create(ctx, &row); err != nil {
		t.Fatal(err)
	}
	defer repo.Delete(ctx, id)

	// 串行 3 次：版本 1 → 4。
	for want := int64(2); want <= 4; want++ {
		v, err := repo.BumpPolicyVersion(ctx, id)
		if err != nil || v != want {
			t.Fatalf("bump = %d / %v, want %d", v, err, want)
		}
	}

	// 并发 10 次：最终版本必须是 14，不能丢失更新。
	const n = 10
	done := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() { _, err := repo.BumpPolicyVersion(ctx, id); done <- err }()
	}
	for i := 0; i < n; i++ {
		if err := <-done; err != nil {
			t.Fatalf("concurrent bump: %v", err)
		}
	}
	got, err := repo.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.PolicyVersion != 14 {
		t.Fatalf("version after 13 bumps = %d, want 14 (atomic increments lost)", got.PolicyVersion)
	}
}

// TestOrgCreateBumpsVersion 验证组织变更确实触发 policy_version 递增——
// 这是"版本对账对 RBAC 策略有效"的真实触发链（此前只有租户配置变更递增）。
func TestOrgCreateBumpsVersion(t *testing.T) {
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
	store := db.New(gdb)
	tenantRepo := repository.NewGormTenantRepository(store)
	ctx := domain.WithSystemCall(context.Background())

	id := "pc_org_" + time.Now().Format("20060102150405.000")
	auth, pw, login, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	row := domain.Tenant{ID: id, Code: id, Name: "org version probe", Status: "active",
		StorageMode: "shared", AuthPolicy: auth, PasswordPolicy: pw, LoginPolicy: login, PolicyVersion: 1}
	if err := tenantRepo.Create(ctx, &row); err != nil {
		t.Fatal(err)
	}
	defer tenantRepo.Delete(ctx, id)

	// 注入 policyChange（真实 bumper + 空 publisher），模拟生产 org repo 装配。
	svc := policychange.New(tenantRepo, nil)
	orgRepo := repository.NewGormOrgRepository(store, nil)
	orgRepo.SetPolicyChange(svc)
	// org repo 的 scoped 要求 ctx 带 tenant；不能用 system ctx（会被 resolve 覆盖）。
	orgCtx := domain.WithTenant(context.Background(), id)
	org := &domain.Org{
		ID:       "pc_org_root_" + time.Now().Format("20060102150405.000"),
		TenantID: id, Code: "probe_root", Name: "Probe Root", Path: "/probe_root",
		Status: "active",
	}
	if err := orgRepo.Create(orgCtx, org); err != nil {
		t.Fatalf("create org: %v", err)
	}
	defer orgRepo.Delete(orgCtx, org.ID)

	got, err := tenantRepo.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.PolicyVersion != 2 {
		t.Fatalf("version after org create = %d, want 2", got.PolicyVersion)
	}
}

// TestRoleCreateViaServiceBumpsVersion 验证角色写路径触发 policy_version 递增——
// P2-5 写端点经 service 的 notifier 调到 policychange，形成完整闭环。
func TestRoleCreateViaServiceBumpsVersion(t *testing.T) {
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
	store := db.New(gdb)
	tenantRepo := repository.NewGormTenantRepository(store)
	pc := policychange.New(tenantRepo, nil)
	sysCtx := domain.WithSystemCall(context.Background())

	id := "pc_role_" + time.Now().Format("20060102150405.000")
	auth, pw, login, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	row := domain.Tenant{ID: id, Code: id, Name: "role version probe", Status: "active",
		StorageMode: "shared", AuthPolicy: auth, PasswordPolicy: pw, LoginPolicy: login, PolicyVersion: 1}
	if err := tenantRepo.Create(sysCtx, &row); err != nil {
		t.Fatal(err)
	}
	defer tenantRepo.Delete(sysCtx, id)

	rbacRepo := repository.NewGormRBACRepository(store)
	svc := service.NewRBACAdminService(rbacRepo)
	svc.SetNotifier(func(ctx context.Context, affected ...string) {
		tid, err := db.ResolveTenant(ctx)
		if err != nil {
			t.Errorf("resolve tenant: %v", err)
			return
		}
		if _, err := pc.Bump(ctx, tid, affected...); err != nil {
			t.Errorf("bump: %v", err)
		}
	})
	// service 用 db.ResolveTenant(ctx)，必须注入真实租户上下文（非 system）。
	tenantCtx := domain.WithTenant(context.Background(), id)
	role, err := svc.CreateRole(tenantCtx, service.RoleInput{Code: "probe_role", Name: "Probe"})
	if err != nil {
		t.Fatalf("create role: %v", err)
	}
	defer rbacRepo.DeleteRole(tenantCtx, role.ID)

	got, err := tenantRepo.GetByID(sysCtx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.PolicyVersion != 2 {
		t.Fatalf("version after role create = %d, want 2", got.PolicyVersion)
	}
}
