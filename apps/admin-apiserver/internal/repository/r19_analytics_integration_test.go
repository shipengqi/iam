package repository_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// R19：窗口内审计日志超过 10,000 条时，概览必须统计全部事件（含较新日期），
// 不能按 created_at 升序截断为最旧的一段。
func TestAnalyticsRepositoryAggregatesOverTenThousandEvents(t *testing.T) {
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	dsn := os.Getenv("TEST_PG_DSN")
	if driver == "mysql" {
		dsn = os.Getenv("TEST_MYSQL_DSN")
	}
	if dsn == "" {
		t.Skip("TEST_PG_DSN / TEST_MYSQL_DSN not set")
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

	const tenantID = "t_analytics_r19"
	cleanup := func() {
		for _, table := range []string{"audit_logs", "webauthn_credentials", "authenticators", "identities", "scim_tokens", "users"} {
			_ = gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", tenantID).Error
		}
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	}
	cleanup()
	defer cleanup()

	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{
		ID: tenantID, Code: "analytics-r19", Name: "Analytics R19", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("tenant: %v", err)
	}

	const (
		oldCount   = 10000
		createRows = 20
		loginRows  = 5
	)
	oldDay := now.AddDate(0, 0, -3)
	newDay := now.AddDate(0, 0, -1)
	rows := make([]*domain.AuditLog, 0, oldCount+createRows+loginRows)
	seq := int64(0)
	for i := 0; i < oldCount; i++ {
		seq++
		rows = append(rows, &domain.AuditLog{
			EventID: fmt.Sprintf("evt_r19_%05d", seq), TenantID: tenantID, Sequence: seq,
			Action: "login", Metadata: `{"outcome":"success"}`, CreatedAt: oldDay,
		})
	}
	for i := 0; i < createRows; i++ {
		seq++
		rows = append(rows, &domain.AuditLog{
			EventID: fmt.Sprintf("evt_r19_%05d", seq), TenantID: tenantID, Sequence: seq,
			Action: "user.create", Metadata: `{"outcome":"failure"}`, CreatedAt: newDay,
		})
	}
	for i := 0; i < loginRows; i++ {
		seq++
		rows = append(rows, &domain.AuditLog{
			EventID: fmt.Sprintf("evt_r19_%05d", seq), TenantID: tenantID, Sequence: seq,
			Action: "federated.login", Metadata: `{"outcome":"failure"}`, CreatedAt: newDay,
		})
	}
	if err := gdb.CreateInBatches(rows, 500).Error; err != nil {
		t.Fatalf("seed audit logs: %v", err)
	}

	repo := repository.NewGormAnalyticsRepository(db.New(gdb))
	ctx := domain.WithTenant(context.Background(), tenantID)
	overview, err := repo.Overview(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	wantTotal := int64(oldCount + createRows + loginRows)
	if overview.Audit.Total != wantTotal || overview.Audit.Success != oldCount || overview.Audit.Failure != createRows+loginRows ||
		overview.Audit.LoginSuccess != oldCount || overview.Audit.LoginFailure != loginRows {
		t.Fatalf("audit = %+v, want total=%d success=%d failure=%d login_success=%d login_failure=%d",
			overview.Audit, wantTotal, oldCount, createRows+loginRows, oldCount, loginRows)
	}
	if len(overview.Trends) != 2 {
		t.Fatalf("trends = %+v, want 2 days", overview.Trends)
	}
	oldPoint, newPoint := overview.Trends[0], overview.Trends[1]
	if oldPoint.Date != oldDay.Format("2006-01-02") || oldPoint.Events != oldCount || oldPoint.Logins != oldCount || oldPoint.Failures != 0 {
		t.Fatalf("old trend point = %+v", oldPoint)
	}
	if newPoint.Date != newDay.Format("2006-01-02") || newPoint.Events != createRows+loginRows || newPoint.Logins != 0 || newPoint.Failures != createRows+loginRows {
		t.Fatalf("new trend point = %+v", newPoint)
	}
	if len(overview.TopActions) != 3 ||
		overview.TopActions[0].Action != "login" || overview.TopActions[0].Count != oldCount ||
		overview.TopActions[1].Action != "user.create" || overview.TopActions[1].Count != createRows ||
		overview.TopActions[2].Action != "federated.login" || overview.TopActions[2].Count != loginRows {
		t.Fatalf("top actions = %+v", overview.TopActions)
	}
}
