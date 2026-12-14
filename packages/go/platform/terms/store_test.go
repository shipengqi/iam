package terms_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/terms"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// dryGorm 只构建 SQL、不连数据库：断言的是查询形状（读哪张表、按哪些列比较），
// 行内容由 B1 真库集成测试覆盖。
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

// CORE-17 回归：Active 必须把「每个 kind 只取最新生效版本」下推到 SQL，
// 而不是把所有历史版本都捞回内存再挑。
func TestGormActiveSelectsLatestVersionPerKind(t *testing.T) {
	gdb := dryGorm(t)
	store := terms.NewGormStore(db.New(gdb))
	ctx := domain.WithTenant(context.Background(), "t1")

	var sqls []string
	const callbackName = "terms-active-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(callbackName, func(tx *gorm.DB) {
		sqls = append(sqls, tx.Statement.SQL.String())
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	t.Cleanup(func() {
		if err := gdb.Callback().Query().Remove(callbackName); err != nil {
			t.Errorf("remove capture callback: %v", err)
		}
	})

	if _, err := store.Active(ctx, "t1", time.Now().UTC()); err != nil {
		t.Fatalf("active: %v", err)
	}
	if len(sqls) != 1 {
		t.Fatalf("Active issued %d queries, want 1: %v", len(sqls), sqls)
	}
	sql := sqls[0]
	for _, want := range []string{
		"FROM \"terms_versions\"",
		"effective_at <=",
		"NOT EXISTS",
		"newer.kind = terms_versions.kind",
		"newer.effective_at > terms_versions.effective_at",
		"newer.created_at > terms_versions.created_at",
		"newer.id > terms_versions.id",
		"ORDER BY kind",
		"tenant_id = ",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("Active SQL 缺少 %q: %s", want, sql)
		}
	}
}
