package gdpr

import (
	"errors"
	"strings"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func dryLockGorm(t *testing.T) *gorm.DB {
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

// CORE-26 回归：Purge 取删除请求行必须 FOR UPDATE SKIP LOCKED 且带租户条件，
// 否则并发清理器会同时删除同一用户的数据并重复计数。
func TestLockDeletionRequestUsesSkipLockedWithTenantScope(t *testing.T) {
	gdb := dryLockGorm(t)
	var captured string
	const name = "gdpr-lock-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		captured = tx.Statement.SQL.String()
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	defer func() {
		if err := gdb.Callback().Query().Remove(name); err != nil {
			t.Errorf("remove capture callback: %v", err)
		}
	}()
	if _, err := lockDeletionRequest(gdb, "t_001", "dr_001"); err != nil {
		t.Fatalf("lock deletion request: %v", err)
	}
	for _, want := range []string{`FROM "deletion_requests"`, "tenant_id = ", "id = ", "FOR UPDATE", "SKIP LOCKED"} {
		if !strings.Contains(captured, want) {
			t.Fatalf("lock SQL missing %q: %s", want, captured)
		}
	}
}

// 被其他清理器锁住而跳过的行（record not found）按已处理跳过，不当作失败。
func TestLockDeletionRequestMapsMissingToAlreadyPurged(t *testing.T) {
	gdb := dryLockGorm(t)
	const name = "gdpr-lock-not-found"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		tx.AddError(gorm.ErrRecordNotFound)
	}); err != nil {
		t.Fatalf("register error callback: %v", err)
	}
	defer func() {
		if err := gdb.Callback().Query().Remove(name); err != nil {
			t.Errorf("remove error callback: %v", err)
		}
	}()
	if _, err := lockDeletionRequest(gdb, "t_001", "dr_001"); !errors.Is(err, ErrAlreadyPurged) {
		t.Fatalf("missing locked row error = %v, want ErrAlreadyPurged", err)
	}
}
