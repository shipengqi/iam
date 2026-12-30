package auditchain

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// R20 大链路压测入口：需显式设置 R20_PERF_TEST=1 与 TEST_PG_DSN（或
// TEST_MYSQL_DSN）。对比完整校验与基于已签名检查点的增量校验耗时，验证
// 增量路径只重算检查点之后的后缀且结果与完整校验一致。
func TestR20LargeChainIncrementalPerf(t *testing.T) {
	if os.Getenv("R20_PERF_TEST") != "1" {
		t.Skip("R20_PERF_TEST not set")
	}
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
	rowsN := 5000
	if raw := os.Getenv("R20_PERF_ROWS"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 10 {
			t.Fatalf("invalid R20_PERF_ROWS %q", raw)
		}
		rowsN = parsed
	}
	const tenantID = "t_r20_perf"

	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	cleanup := func() {
		_ = gdb.Exec("DELETE FROM audit_checkpoints WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM audit_logs WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM audit_chain_heads WHERE tenant_id = ?", tenantID).Error
	}
	cleanup()
	defer cleanup()

	codec := Codec{}
	rows := make([]*domain.AuditLog, 0, rowsN)
	prev := ""
	now := time.Now().UTC()
	for i := 1; i <= rowsN; i++ {
		event := AuditEvent{
			ID: fmt.Sprintf("r20_perf_%06d", i), TenantID: tenantID,
			ActorID: "u_perf", Action: "login", Resource: "auth", Outcome: "success",
			OccurredAt: now.Add(time.Duration(i) * time.Millisecond),
			Details:    map[string]any{"n": i},
		}
		row, err := codec.Encode(event)
		if err != nil {
			t.Fatal(err)
		}
		row.Sequence = int64(i)
		row.Hash = codec.Hash(prev, event)
		prev = row.Hash
		rows = append(rows, &row)
	}
	if err := gdb.CreateInBatches(rows, 500).Error; err != nil {
		t.Fatalf("seed audit rows: %v", err)
	}
	if err := gdb.Create(&Head{TenantID: tenantID, Sequence: int64(rowsN), HeadHash: prev, UpdatedAt: now}).Error; err != nil {
		t.Fatalf("seed chain head: %v", err)
	}

	store := db.New(gdb)
	signer, err := NewHMACCheckpointSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	chain := New(store, signer)
	ctx := context.Background()
	if _, err := chain.ExportCheckpoint(ctx, tenantID); err != nil {
		t.Fatalf("initial checkpoint export: %v", err)
	}

	// 追加 100 条新审计，使检查点落后于链头，再比较全量与增量校验。
	const extra = 100
	more := make([]*domain.AuditLog, 0, extra)
	seq := int64(rowsN)
	for i := 1; i <= extra; i++ {
		seq++
		event := AuditEvent{
			ID: fmt.Sprintf("r20_perf_extra_%06d", i), TenantID: tenantID,
			ActorID: "u_perf", Action: "login", Resource: "auth", Outcome: "success",
			OccurredAt: now.Add(time.Duration(seq) * time.Millisecond),
			Details:    map[string]any{"extra": i},
		}
		row, err := codec.Encode(event)
		if err != nil {
			t.Fatal(err)
		}
		row.Sequence = seq
		row.Hash = codec.Hash(prev, event)
		prev = row.Hash
		more = append(more, &row)
	}
	if err := gdb.CreateInBatches(more, 500).Error; err != nil {
		t.Fatalf("append audit rows: %v", err)
	}
	if err := gdb.Model(&Head{}).Where("tenant_id = ?", tenantID).Updates(map[string]any{
		"sequence": seq, "head_hash": prev, "updated_at": time.Now().UTC(),
	}).Error; err != nil {
		t.Fatalf("advance chain head: %v", err)
	}

	fullStart := time.Now()
	fullHead, err := chain.Verify(ctx, tenantID)
	fullElapsed := time.Since(fullStart)
	if err != nil {
		t.Fatalf("full verify: %v", err)
	}
	incStart := time.Now()
	inc, err := chain.VerifyIncremental(ctx, tenantID)
	incElapsed := time.Since(incStart)
	if err != nil {
		t.Fatalf("incremental verify: %v", err)
	}
	if inc.Head.Sequence != fullHead.Sequence || inc.Head.HeadHash != fullHead.HeadHash {
		t.Fatalf("incremental head %+v != full head %+v", inc.Head, fullHead)
	}
	if !inc.Incremental || inc.Checkpoint == nil || inc.Checkpoint.Sequence != int64(rowsN) {
		t.Fatalf("incremental result = %+v", inc)
	}
	exportStart := time.Now()
	if _, err := chain.ExportCheckpoint(ctx, tenantID); err != nil {
		t.Fatalf("incremental checkpoint export: %v", err)
	}
	exportElapsed := time.Since(exportStart)
	t.Logf("R20 perf driver=%s rows=%d extra=%d full=%s incremental=%s export=%s",
		driver, rowsN, extra, fullElapsed, incElapsed, exportElapsed)
}
