package deliveryledger

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type retentionCall struct {
	table  string
	cutoff time.Time
	batch  int
}

type fakeRetentionStore struct {
	calls   []retentionCall
	batches map[string][]int64
	errs    map[string]error
}

func (f *fakeRetentionStore) sweep(table string, cutoff time.Time, batch int) (int64, error) {
	f.calls = append(f.calls, retentionCall{table: table, cutoff: cutoff, batch: batch})
	if err := f.errs[table]; err != nil {
		return 0, err
	}
	queue := f.batches[table]
	if len(queue) == 0 {
		return 0, nil
	}
	n := queue[0]
	f.batches[table] = queue[1:]
	return n, nil
}

func (f *fakeRetentionStore) SweepDeliveryRecords(_ context.Context, cutoff time.Time, batch int) (int64, error) {
	return f.sweep("delivery_records", cutoff, batch)
}

func (f *fakeRetentionStore) SweepOutboxEvents(_ context.Context, cutoff time.Time, batch int) (int64, error) {
	return f.sweep("outbox_events", cutoff, batch)
}

func (f *fakeRetentionStore) SweepConsumerReceipts(_ context.Context, cutoff time.Time, batch int) (int64, error) {
	return f.sweep("consumer_receipts", cutoff, batch)
}

func (f *fakeRetentionStore) SweepOperationRecords(_ context.Context, cutoff time.Time, batch int) (int64, error) {
	return f.sweep("operation_records", cutoff, batch)
}

func TestR22NewRetentionSweeperValidation(t *testing.T) {
	store := &fakeRetentionStore{}
	if _, err := NewRetentionSweeper(nil, time.Hour, 10, time.Hour); err == nil {
		t.Fatal("nil store must be rejected")
	}
	if _, err := NewRetentionSweeper(store, 0, 10, time.Hour); err == nil {
		t.Fatal("zero retention must be rejected")
	}
	if _, err := NewRetentionSweeper(store, time.Hour, 0, time.Hour); err == nil {
		t.Fatal("zero batch must be rejected")
	}
	if _, err := NewRetentionSweeper(store, time.Hour, 10, 0); err == nil {
		t.Fatal("zero interval must be rejected")
	}
	if _, err := NewRetentionSweeper(store, time.Hour, 10, time.Hour); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
}

// R22：一次清理遍历四张表，每张表按批删到不足一批为止，且使用同一固定截止点。
func TestR22SweepOnceBatchesAllTablesWithFixedCutoff(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	store := &fakeRetentionStore{batches: map[string][]int64{
		"delivery_records":  {2, 2, 1},
		"outbox_events":     {0},
		"consumer_receipts": {2, 0},
		"operation_records": {1},
	}}
	sweeper, err := NewRetentionSweeper(store, 24*time.Hour, 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sweeper.now = func() time.Time { return now }
	report, err := sweeper.SweepOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if report.DeliveryRecords != 5 || report.OutboxEvents != 0 || report.ConsumerReceipts != 2 || report.OperationRecords != 1 {
		t.Fatalf("report = %+v", report)
	}
	if report.Total() != 8 {
		t.Fatalf("total = %d, want 8", report.Total())
	}
	wantCutoff := now.Add(-24 * time.Hour)
	if len(store.calls) != 3+1+2+1 {
		t.Fatalf("calls = %+v, want 7", store.calls)
	}
	order := []string{"delivery_records", "delivery_records", "delivery_records", "outbox_events", "consumer_receipts", "consumer_receipts", "operation_records"}
	for i, call := range store.calls {
		if call.table != order[i] {
			t.Fatalf("call %d table = %s, want %s", i, call.table, order[i])
		}
		if !call.cutoff.Equal(wantCutoff) {
			t.Fatalf("call %d cutoff = %s, want %s", i, call.cutoff, wantCutoff)
		}
		if call.batch != 2 {
			t.Fatalf("call %d batch = %d, want 2", i, call.batch)
		}
	}
}

func TestR22SweepOnceStopsOnErrorAndReportsPartialCounts(t *testing.T) {
	store := &fakeRetentionStore{
		batches: map[string][]int64{"delivery_records": {2, 1}},
		errs:    map[string]error{"outbox_events": errors.New("boom")},
	}
	sweeper, err := NewRetentionSweeper(store, time.Hour, 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	report, err := sweeper.SweepOnce(context.Background())
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want outbox failure", err)
	}
	if report.DeliveryRecords != 3 || report.OutboxEvents != 0 || report.ConsumerReceipts != 0 {
		t.Fatalf("partial report = %+v", report)
	}
	for _, call := range store.calls {
		if call.table == "consumer_receipts" || call.table == "operation_records" {
			t.Fatalf("sweep continued after error: %+v", store.calls)
		}
	}
}

func TestR22SweepOnceHonorsCancelledContext(t *testing.T) {
	store := &fakeRetentionStore{batches: map[string][]int64{"delivery_records": {2}}}
	sweeper, err := NewRetentionSweeper(store, time.Hour, 2, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sweeper.SweepOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if len(store.calls) != 0 {
		t.Fatalf("cancelled sweep still called store: %+v", store.calls)
	}
}

func TestR22RunRequiresReportAndStopsOnCancel(t *testing.T) {
	sweeper, err := NewRetentionSweeper(&fakeRetentionStore{}, time.Hour, 10, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if err := sweeper.Run(context.Background(), nil); err == nil {
		t.Fatal("missing report callback must be rejected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	called := false
	err = sweeper.Run(ctx, func(report RetentionReport, err error) {
		if err != nil {
			t.Errorf("unexpected sweep error: %v", err)
		}
		if !called {
			called = true
			cancel()
		}
	})
	if err != nil {
		t.Fatalf("Run returned %v", err)
	}
	if !called {
		t.Fatal("report callback was never invoked")
	}
}

type retentionSQLLogger struct {
	mu   sync.Mutex
	sqls []string
}

func (l *retentionSQLLogger) LogMode(logger.LogLevel) logger.Interface { return l }
func (l *retentionSQLLogger) Info(context.Context, string, ...any)     {}
func (l *retentionSQLLogger) Warn(context.Context, string, ...any)     {}
func (l *retentionSQLLogger) Error(context.Context, string, ...any)    {}
func (l *retentionSQLLogger) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	if sql, _ := fc(); sql != "" {
		l.mu.Lock()
		l.sqls = append(l.sqls, sql)
		l.mu.Unlock()
	}
}
func (l *retentionSQLLogger) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.sqls
	l.sqls = nil
	return out
}

func dryRetentionGorm(t *testing.T, dialect string) (*gorm.DB, *retentionSQLLogger) {
	t.Helper()
	sqlLog := &retentionSQLLogger{}
	cfg := &gorm.Config{DryRun: true, DisableAutomaticPing: true, SkipDefaultTransaction: true, Logger: sqlLog}
	var gdb *gorm.DB
	var err error
	switch dialect {
	case "postgres":
		gdb, err = gorm.Open(
			postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}), cfg,
		)
	case "mysql":
		gdb, err = gorm.Open(
			mysql.New(mysql.Config{DSN: "user:pass@tcp(127.0.0.1:1)/iam?parseTime=true", SkipInitializeWithVersion: true}), cfg,
		)
	default:
		t.Fatalf("unsupported dialect %q", dialect)
	}
	if err != nil {
		t.Fatalf("open dry-run %s gorm: %v", dialect, err)
	}
	return gdb, sqlLog
}

// R22：四张表的清理谓词必须同时出现在选择与删除 SQL 中，未完成投递保护
// 依赖 delivery_records 的 NOT EXISTS 子查询。
func TestR22RetentionSQLShapeBothDialects(t *testing.T) {
	cutoff := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	for _, dialect := range []string{"postgres", "mysql"} {
		t.Run(dialect, func(t *testing.T) {
			gdb, sqlLog := dryRetentionGorm(t, dialect)
			check := func(model any, idColumn string, condition func(time.Time) (string, []any), wants []string) {
				t.Helper()
				cond, args := condition(cutoff)
				sqlLog.take()
				var rows []map[string]any
				if err := gdb.Model(model).Where(cond, args...).Order(idColumn).Limit(10).Find(&rows).Error; err != nil {
					t.Fatalf("dry select %T: %v", model, err)
				}
				if err := gdb.Where(cond, args...).Where(idColumn+" IN ?", []string{"a", "b"}).Delete(model).Error; err != nil {
					t.Fatalf("dry delete %T: %v", model, err)
				}
				all := strings.Join(sqlLog.take(), "\n")
				if !strings.Contains(all, "SELECT") {
					t.Fatalf("missing SELECT for %T:\n%s", model, all)
				}
				if !strings.Contains(all, "DELETE FROM") {
					t.Fatalf("missing DELETE for %T:\n%s", model, all)
				}
				for _, want := range wants {
					if !strings.Contains(all, want) {
						t.Fatalf("%T SQL missing %q:\n%s", model, want, all)
					}
				}
			}

			check(&DeliveryRecord{}, "id", retentionDeliveryCondition, []string{
				"DELETE FROM", "delivery_records", "status IN", "updated_at <", "id IN",
			})
			check(&uow.Outbox{}, "id", retentionOutboxCondition, []string{
				"DELETE FROM", "outbox_events", "published_at IS NOT NULL", "published_at <", "NOT EXISTS", "delivery_records", "status IN", "id IN",
			})
			check(&ConsumerReceipt{}, "event_id", retentionReceiptCondition, []string{
				"DELETE FROM", "consumer_receipts", "created_at <", "NOT EXISTS", "delivery_records", "status IN", "event_id IN",
			})
			check(&uow.Operation{}, "id", retentionOperationCondition, []string{
				"DELETE FROM", "operation_records", "created_at <", "id IN",
			})
		})
	}
}

func TestR22TerminalStatusesStayDisjointFromRetryable(t *testing.T) {
	for _, status := range terminalDeliveryStatuses {
		for _, retryable := range retryableDeliveryStatuses {
			if status == retryable {
				t.Fatalf("status %q cannot be both terminal and retryable", status)
			}
		}
	}
}
