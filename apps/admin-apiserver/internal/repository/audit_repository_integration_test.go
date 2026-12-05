package repository_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestAuditRepositoryIntegration 验证审计查询的租户隔离、过滤与游标分页。
func TestAuditRepositoryIntegration(t *testing.T) {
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

	const tenantID = "t_audit_repo_int"
	clean := func() {
		_ = gdb.Exec("DELETE FROM audit_logs WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	}
	clean()
	defer clean()

	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{
		ID: tenantID, Code: "audit-repo-int", Name: "Audit Repo Integration", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("tenant: %v", err)
	}
	for i := 1; i <= 3; i++ {
		row := domain.AuditLog{
			TenantID: tenantID, EventID: "audit_repo_" + string(rune('0'+i)),
			ActorID: "u_audit", ActorType: "user", Action: "login",
			Target: "auth", CreatedAt: now.Add(time.Duration(i) * time.Second),
			Sequence: int64(i), Hash: "h" + string(rune('0'+i)), Metadata: "{}",
		}
		if err := gdb.Create(&row).Error; err != nil {
			t.Fatalf("audit row %d: %v", i, err)
		}
	}
	// 跨租户行不应出现在结果中。
	other := domain.AuditLog{
		TenantID: "t_audit_repo_other", EventID: "audit_repo_other",
		ActorID: "u_audit", Action: "login", Target: "auth", CreatedAt: now, Metadata: "{}",
	}
	if err := gdb.Create(&other).Error; err != nil {
		t.Fatalf("other tenant row: %v", err)
	}
	defer func() { _ = gdb.Exec("DELETE FROM audit_logs WHERE tenant_id = ?", "t_audit_repo_other").Error }()

	repo := repository.NewGormAuditRepository(db.New(gdb))
	ctx := domain.WithTenant(context.Background(), tenantID)

	rows, err := repo.List(ctx, repository.AuditFilter{Actor: "u_audit", Limit: 2})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("List count = %d, want 2", len(rows))
	}
	for _, row := range rows {
		if row.TenantID != tenantID || row.ActorID != "u_audit" {
			t.Fatalf("filter leaked row: %+v", row)
		}
	}
	// 游标分页：第二页不能与第一页重叠。
	page2, err := repo.List(ctx, repository.AuditFilter{Actor: "u_audit", Cursor: rows[1].ID, Limit: 2})
	if err != nil {
		t.Fatalf("List page 2: %v", err)
	}
	if len(page2) != 1 || page2[0].ID == rows[0].ID || page2[0].ID == rows[1].ID {
		t.Fatalf("cursor page = %+v", page2)
	}

	filtered, err := repo.List(ctx, repository.AuditFilter{Action: "logout"})
	if err != nil {
		t.Fatalf("List filtered: %v", err)
	}
	if len(filtered) != 0 {
		t.Fatalf("action filter returned %d rows", len(filtered))
	}

	all, err := repo.Export(ctx, repository.AuditFilter{})
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("Export count = %d, want 3", len(all))
	}
	csv := repository.AuditCSV(all)
	if len(csv) == 0 || csv[len(csv)-1] != '\n' {
		t.Fatalf("CSV malformed: %q", csv)
	}

	// 无租户上下文必须 fail-closed。
	if _, err := repo.List(context.Background(), repository.AuditFilter{}); err == nil {
		t.Fatal("List without tenant context must fail")
	}
}
