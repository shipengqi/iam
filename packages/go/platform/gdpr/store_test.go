package gdpr_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// dryGorm 返回一个只构建 SQL、不连数据库的句柄。导出这一层要守的约束是 SQL 形状：
// 读的是哪张表、按哪一列过滤、是否带租户条件，而不是行内容。
func dryGorm(t *testing.T) *gorm.DB {
	t.Helper()
	gdb, err := gorm.Open(
		postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}),
		&gorm.Config{DryRun: true, DisableAutomaticPing: true, Logger: logger.Default.LogMode(logger.Silent)},
	)
	if err != nil {
		t.Fatalf("open dry-run gorm: %v", err)
	}
	return gdb
}

// captureSQL 记录一次调用期间下发的全部查询 SQL（DryRun 下保留 Statement.SQL）。
func captureSQL(t *testing.T, gdb *gorm.DB, run func()) []string {
	t.Helper()
	var sqls []string
	name := "gdpr-export-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		sqls = append(sqls, tx.Statement.SQL.String())
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	t.Cleanup(func() {
		if err := gdb.Callback().Query().Remove(name); err != nil {
			t.Errorf("remove capture callback: %v", err)
		}
	})
	run()
	return sqls
}

func exportSQL(t *testing.T) []string {
	t.Helper()
	gdb := dryGorm(t)
	store := gdpr.NewGormStore(db.New(gdb))
	ctx := domain.WithTenant(context.Background(), "t_001")
	return captureSQL(t, gdb, func() {
		if _, err := store.Export(ctx, "t_001", "u_001"); err != nil {
			t.Fatalf("export: %v", err)
		}
	})
}

// CORE-03 回归：SCIM 组关系是 (tenant_id, group_id, member_id, member_type) 桥表。
// 目标结构体没有 TableName()，按模型名推导会查到不存在的 group_membership_views；
// 该表也没有 user_id 列，必须按 member_id + member_type 过滤。
func TestExportGroupMembershipsReadsSCIMBridgeTable(t *testing.T) {
	var found string
	for _, sql := range exportSQL(t) {
		if strings.Contains(sql, "scim_group_members") {
			found = sql
			break
		}
	}
	if found == "" {
		t.Fatal("导出没有查询 scim_group_members")
	}
	for _, want := range []string{"group_id", "member_type", "created_at", "member_id = ", "member_type = ", "tenant_id = "} {
		if !strings.Contains(found, want) {
			t.Errorf("组关系查询缺少 %q: %s", want, found)
		}
	}
	if strings.Contains(found, "user_id") {
		t.Errorf("组关系表没有 user_id 列，不能按 user_id 过滤: %s", found)
	}
}

func TestExportNeverQueriesDerivedGroupMembershipView(t *testing.T) {
	for _, sql := range exportSQL(t) {
		if strings.Contains(sql, "group_membership_views") {
			t.Fatalf("导出命中了不存在的推导表: %s", sql)
		}
	}
}

// 导出跨多张表，每一条都必须带租户条件；组关系换成显式 Table 后同样不能漏。
func TestExportScopesEveryQueryToTenant(t *testing.T) {
	sqls := exportSQL(t)
	if len(sqls) == 0 {
		t.Fatal("导出没有下发任何查询")
	}
	for _, sql := range sqls {
		if !strings.Contains(sql, "tenant_id = ") {
			t.Errorf("导出查询缺少租户条件: %s", sql)
		}
	}
}

// 声明租户不得覆盖可信 context 中的租户：跨租户导出必须硬拒绝。
func TestExportRejectsForeignTenantContext(t *testing.T) {
	gdb := dryGorm(t)
	store := gdpr.NewGormStore(db.New(gdb))
	ctx := domain.WithTenant(context.Background(), "t_other")
	if _, err := store.Export(ctx, "t_001", "u_001"); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("跨租户导出应拒绝, got %v", err)
	}
}
