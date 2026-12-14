package consent

import (
	"strings"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// dryGorm 返回一个只构建 SQL、不连数据库的句柄。AUTH-27 的修复靠「锁主体行」
// 和「租户条件」两件事成立，这两件都必须能从 SQL 形状上证伪。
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

func captureQuery(t *testing.T, gdb *gorm.DB, run func()) string {
	t.Helper()
	var sqls []string
	const name = "consent-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		sqls = append(sqls, tx.Statement.SQL.String())
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	defer func() {
		if err := gdb.Callback().Query().Remove(name); err != nil {
			t.Fatalf("remove capture callback: %v", err)
		}
	}()
	run()
	return strings.Join(sqls, "\n")
}

// 串行化点必须是主体行上的 FOR UPDATE，并且带租户条件：锁到别的租户的用户
// 既串行错了对象，也把跨租户写入放进了同一个临界区。
func TestLockSubjectLocksUsersRowWithTenantScope(t *testing.T) {
	gdb := dryGorm(t)
	sql := captureQuery(t, gdb, func() { _ = lockSubject(gdb, "t_1", "u_1") })
	t.Logf("lock SQL: %s", sql)
	for _, want := range []string{`FROM "users"`, "tenant_id = ", "id = ", "FOR UPDATE"} {
		if !strings.Contains(sql, want) {
			t.Fatalf("lock SQL missing %q: %s", want, sql)
		}
	}
}

// 读 active 授权必须同时按租户、主体、客户端与 revoked_at 过滤，
// 否则并发合并会读到别的租户或已撤销的记录。
func TestFirstActiveIsTenantScopedAndIgnoresRevoked(t *testing.T) {
	gdb := dryGorm(t)
	sql := captureQuery(t, gdb, func() {
		_, _ = firstActive(gdb.Where("tenant_id = ?", "t_1"), "u_1", "app1")
	})
	t.Logf("active SQL: %s", sql)
	for _, want := range []string{`FROM "oauth_grants"`, "tenant_id = ", "user_id = ", "client_id = ", "revoked_at IS NULL"} {
		if !strings.Contains(sql, want) {
			t.Fatalf("active SQL missing %q: %s", want, sql)
		}
	}
}
