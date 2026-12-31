package deliveryledger_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

func openR22DB(t *testing.T) (*gorm.DB, string) {
	t.Helper()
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
		t.Fatalf("open database: %v", err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatalf("resolve sql.DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return gdb, driver
}

func r22EventJSON(t *testing.T, eventID, tenantID string, at time.Time) string {
	t.Helper()
	body, err := json.Marshal(mq.Event{
		ID: eventID, Type: mq.EventAuditLogged, TenantID: tenantID,
		Payload: json.RawMessage(`{"id":"` + eventID + `"}`), OccurredAt: at,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func r22Cleanup(t *testing.T, gdb *gorm.DB, tenantID string) {
	t.Helper()
	for _, table := range []string{"delivery_records", "consumer_receipts", "outbox_events", "operation_records"} {
		if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", tenantID).Error; err != nil {
			t.Errorf("cleanup %s: %v", table, err)
		}
	}
}

// R22：真实数据库下，清理只删除保留期外的终态运营行；未完成投递及其原始
// outbox 事件/收据必须保留，重试扫描仍能读到原始事件。
func TestR22RetentionSweepProtectsUnfinishedWork(t *testing.T) {
	gdb, _ := openR22DB(t)
	now := time.Now().UTC()
	suffix := fmt.Sprint(time.Now().UnixNano())
	tenantID := "r22_" + suffix
	t.Cleanup(func() { r22Cleanup(t, gdb, tenantID) })

	old := now.Add(-72 * time.Hour)
	recent := now.Add(-time.Hour)
	completed := old
	oldPublished := old
	recentPublished := recent

	delivery := []deliveryledger.DeliveryRecord{
		{ID: "dr_old_ok_" + suffix, TenantID: tenantID, EventID: "evt_old_ok", Kind: "webhook", TargetKey: "k1", Status: deliveryledger.DeliverySucceeded, NextAttemptAt: old, CreatedAt: old, UpdatedAt: old},
		{ID: "dr_old_cancel_" + suffix, TenantID: tenantID, EventID: "evt_old_cancel", Kind: "webhook", TargetKey: "k2", Status: deliveryledger.DeliveryCancelled, NextAttemptAt: old, CreatedAt: old, UpdatedAt: old},
		{ID: "dr_old_abandon_" + suffix, TenantID: tenantID, EventID: "evt_old_abandon", Kind: "webhook", TargetKey: "k3", Status: deliveryledger.DeliveryAbandoned, NextAttemptAt: old, CreatedAt: old, UpdatedAt: old},
		{ID: "dr_old_pending_" + suffix, TenantID: tenantID, EventID: "evt_old_pending", Kind: "webhook", TargetKey: "k4", Status: deliveryledger.DeliveryPending, NextAttemptAt: old, CreatedAt: old, UpdatedAt: old},
		{ID: "dr_old_failed_" + suffix, TenantID: tenantID, EventID: "evt_old_failed", Kind: "webhook", TargetKey: "k5", Status: deliveryledger.DeliveryFailed, Attempts: 1, NextAttemptAt: old, CreatedAt: old, UpdatedAt: old},
		{ID: "dr_old_unknown_" + suffix, TenantID: tenantID, EventID: "evt_old_unknown", Kind: "sms", TargetKey: "k6", Status: deliveryledger.DeliveryUnknown, Attempts: 1, NextAttemptAt: old, CreatedAt: old, UpdatedAt: old},
		{ID: "dr_recent_ok_" + suffix, TenantID: tenantID, EventID: "evt_recent_ok", Kind: "webhook", TargetKey: "k7", Status: deliveryledger.DeliverySucceeded, NextAttemptAt: recent, CreatedAt: recent, UpdatedAt: recent},
	}
	if err := gdb.Create(&delivery).Error; err != nil {
		t.Fatalf("seed delivery records: %v", err)
	}

	outbox := []uow.Outbox{
		{ID: "evt_old_ok", TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, "evt_old_ok", tenantID, old), CreatedAt: old, AvailableAt: old, PublishedAt: &oldPublished},
		{ID: "evt_old_cancel", TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, "evt_old_cancel", tenantID, old), CreatedAt: old, AvailableAt: old, PublishedAt: &oldPublished},
		{ID: "evt_old_abandon", TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, "evt_old_abandon", tenantID, old), CreatedAt: old, AvailableAt: old, PublishedAt: &oldPublished},
		{ID: "evt_old_pending", TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, "evt_old_pending", tenantID, old), CreatedAt: old, AvailableAt: old, PublishedAt: &oldPublished},
		{ID: "evt_old_failed", TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, "evt_old_failed", tenantID, old), CreatedAt: old, AvailableAt: old, PublishedAt: &oldPublished},
		{ID: "evt_old_unknown", TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, "evt_old_unknown", tenantID, old), CreatedAt: old, AvailableAt: old, PublishedAt: &oldPublished},
		{ID: "evt_old_unpublished", TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, "evt_old_unpublished", tenantID, old), CreatedAt: old, AvailableAt: old},
		{ID: "evt_recent_ok", TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, "evt_recent_ok", tenantID, recent), CreatedAt: recent, AvailableAt: recent, PublishedAt: &recentPublished},
	}
	if err := gdb.Create(&outbox).Error; err != nil {
		t.Fatalf("seed outbox: %v", err)
	}

	recentEvent := mq.Event{
		ID: "evt_recent_ok", Type: mq.EventAuditLogged, TenantID: tenantID,
		Payload: json.RawMessage(`{"id":"evt_recent_ok"}`), OccurredAt: recent,
	}
	recentFingerprint, err := deliveryledger.EventFingerprint(recentEvent)
	if err != nil {
		t.Fatal(err)
	}

	receipts := []deliveryledger.ConsumerReceipt{
		{EventID: "evt_old_ok", TenantID: tenantID, Topic: "audit", EventType: mq.EventAuditLogged, PayloadHash: "h1", Status: deliveryledger.ReceiptDelivering, CreatedAt: old},
		{EventID: "evt_old_cancel", TenantID: tenantID, Topic: "audit", EventType: mq.EventAuditLogged, PayloadHash: "h2", Status: deliveryledger.ReceiptDelivering, CreatedAt: old},
		{EventID: "evt_old_abandon", TenantID: tenantID, Topic: "audit", EventType: mq.EventAuditLogged, PayloadHash: "h3", Status: deliveryledger.ReceiptAudited, CreatedAt: old, CompletedAt: &completed},
		{EventID: "evt_old_pending", TenantID: tenantID, Topic: "audit", EventType: mq.EventAuditLogged, PayloadHash: "h4", Status: deliveryledger.ReceiptDelivering, CreatedAt: old},
		{EventID: "evt_old_failed", TenantID: tenantID, Topic: "audit", EventType: mq.EventAuditLogged, PayloadHash: "h5", Status: deliveryledger.ReceiptDelivering, CreatedAt: old},
		{EventID: "evt_old_unknown", TenantID: tenantID, Topic: "audit", EventType: mq.EventAuditLogged, PayloadHash: "h6", Status: deliveryledger.ReceiptDelivering, CreatedAt: old},
		{EventID: "evt_recent_ok", TenantID: tenantID, Topic: "audit", EventType: mq.EventAuditLogged, PayloadHash: recentFingerprint, Status: deliveryledger.ReceiptDelivering, CreatedAt: recent},
	}
	if err := gdb.Create(&receipts).Error; err != nil {
		t.Fatalf("seed consumer receipts: %v", err)
	}

	operations := make([]uow.Operation, 0, 6)
	for i := 0; i < 5; i++ {
		operations = append(operations, uow.Operation{
			ID: fmt.Sprintf("op_old_%d_%s", i, suffix), TenantID: tenantID, IdentityTenantID: tenantID,
			ActorID: "u_actor", Action: "user.update", InputHash: "in", ResultJSON: `{}`, PolicyVersion: 1, CreatedAt: old,
		})
	}
	operations = append(operations, uow.Operation{
		ID: "op_recent_" + suffix, TenantID: tenantID, IdentityTenantID: tenantID,
		ActorID: "u_actor", Action: "user.update", InputHash: "in", ResultJSON: `{}`, PolicyVersion: 1, CreatedAt: recent,
	})
	if err := gdb.Create(&operations).Error; err != nil {
		t.Fatalf("seed operation records: %v", err)
	}

	sweeper, err := deliveryledger.NewRetentionSweeper(
		deliveryledger.NewGormRetentionStore(db.New(gdb)), 24*time.Hour, 2, time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	report, err := sweeper.SweepOnce(context.Background())
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if report.DeliveryRecords != 3 {
		t.Fatalf("deleted delivery records = %d, want 3 (old terminal only)", report.DeliveryRecords)
	}
	if report.OutboxEvents != 3 {
		t.Fatalf("deleted outbox events = %d, want 3 (old published without retryable deliveries)", report.OutboxEvents)
	}
	if report.ConsumerReceipts != 3 {
		t.Fatalf("deleted consumer receipts = %d, want 3 (old receipts without retryable deliveries)", report.ConsumerReceipts)
	}
	if report.OperationRecords != 5 {
		t.Fatalf("deleted operation records = %d, want 5 (batched)", report.OperationRecords)
	}

	var remainingDeliveries []deliveryledger.DeliveryRecord
	if err := gdb.Where("tenant_id = ?", tenantID).Order("id").Find(&remainingDeliveries).Error; err != nil {
		t.Fatal(err)
	}
	if len(remainingDeliveries) != 4 {
		t.Fatalf("remaining deliveries = %+v, want pending/failed/unknown/recent", remainingDeliveries)
	}
	for _, row := range remainingDeliveries {
		if row.ID == "dr_old_ok_"+suffix || row.ID == "dr_old_cancel_"+suffix || row.ID == "dr_old_abandon_"+suffix {
			t.Fatalf("terminal old delivery survived sweep: %+v", row)
		}
	}

	var remainingOutbox []uow.Outbox
	if err := gdb.Where("tenant_id = ?", tenantID).Order("id").Find(&remainingOutbox).Error; err != nil {
		t.Fatal(err)
	}
	keptOutbox := map[string]bool{}
	for _, row := range remainingOutbox {
		keptOutbox[row.ID] = true
	}
	for _, id := range []string{"evt_old_pending", "evt_old_failed", "evt_old_unknown", "evt_old_unpublished", "evt_recent_ok"} {
		if !keptOutbox[id] {
			t.Fatalf("protected outbox event %s was deleted; remaining=%v", id, keptOutbox)
		}
	}
	for _, id := range []string{"evt_old_ok", "evt_old_cancel", "evt_old_abandon"} {
		if keptOutbox[id] {
			t.Fatalf("terminal old outbox event %s survived sweep", id)
		}
	}

	var remainingReceipts []deliveryledger.ConsumerReceipt
	if err := gdb.Where("tenant_id = ?", tenantID).Order("event_id").Find(&remainingReceipts).Error; err != nil {
		t.Fatal(err)
	}
	keptReceipts := map[string]bool{}
	for _, row := range remainingReceipts {
		keptReceipts[row.EventID] = true
	}
	for _, id := range []string{"evt_old_pending", "evt_old_failed", "evt_old_unknown", "evt_recent_ok"} {
		if !keptReceipts[id] {
			t.Fatalf("protected receipt %s was deleted; remaining=%v", id, keptReceipts)
		}
	}
	for _, id := range []string{"evt_old_ok", "evt_old_cancel", "evt_old_abandon"} {
		if keptReceipts[id] {
			t.Fatalf("terminal old receipt %s survived sweep", id)
		}
	}

	var remainingOps int64
	if err := gdb.Model(&uow.Operation{}).Where("tenant_id = ?", tenantID).Count(&remainingOps).Error; err != nil {
		t.Fatal(err)
	}
	if remainingOps != 1 {
		t.Fatalf("remaining operation records = %d, want 1 recent", remainingOps)
	}

	// 清理后重试扫描仍能取回受保护事件的原始信封。
	deliveries := deliveryledger.NewDeliveryStore(db.New(gdb))
	due, err := deliveries.DueEvents(context.Background(), now, 100)
	if err != nil {
		t.Fatalf("DueEvents after sweep: %v", err)
	}
	found := map[string]bool{}
	for _, event := range due {
		if event.TenantID == tenantID {
			found[event.ID] = true
		}
	}
	for _, id := range []string{"evt_old_pending", "evt_old_failed", "evt_old_unknown"} {
		if !found[id] {
			t.Fatalf("retry scan lost protected event %s after sweep: %v", id, found)
		}
	}
	if found["evt_old_ok"] {
		t.Fatal("retry scan returned a deleted terminal event")
	}

	// 保留期内的收据仍能吸收重复事件，清理没有破坏重放恢复。
	if _, err := deliveries.Plan(context.Background(), recentEvent, nil); err != nil {
		t.Fatalf("replay within retention window: %v", err)
	}
	var recentReceiptCount int64
	if err := gdb.Model(&deliveryledger.ConsumerReceipt{}).
		Where("event_id = ? AND tenant_id = ?", recentEvent.ID, tenantID).
		Count(&recentReceiptCount).Error; err != nil {
		t.Fatal(err)
	}
	if recentReceiptCount != 1 {
		t.Fatalf("recent receipt count = %d, want 1 preserved receipt", recentReceiptCount)
	}
}

// R22 真库压测入口：显式设置 R22_PERF_TEST=1 与 TEST_PG_DSN（或
// TEST_MYSQL_DSN）。写入大批终态运营行并记录清理耗时与表/索引体积。
func TestR22RetentionSweepPerf(t *testing.T) {
	if os.Getenv("R22_PERF_TEST") != "1" {
		t.Skip("R22_PERF_TEST not set")
	}
	rows := 20000
	if raw := os.Getenv("R22_PERF_ROWS"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			rows = parsed
		}
	}
	gdb, driver := openR22DB(t)
	now := time.Now().UTC()
	suffix := fmt.Sprint(time.Now().UnixNano())
	tenantID := "r22_perf_" + suffix
	t.Cleanup(func() { r22Cleanup(t, gdb, tenantID) })

	old := now.Add(-72 * time.Hour)
	oldPublished := old
	deliveries := make([]deliveryledger.DeliveryRecord, 0, rows)
	receipts := make([]deliveryledger.ConsumerReceipt, 0, rows)
	outbox := make([]uow.Outbox, 0, rows)
	operations := make([]uow.Operation, 0, rows)
	for i := 0; i < rows; i++ {
		eventID := fmt.Sprintf("evt_perf_%s_%d", suffix, i)
		deliveries = append(deliveries, deliveryledger.DeliveryRecord{
			ID: fmt.Sprintf("dr_perf_%s_%d", suffix, i), TenantID: tenantID, EventID: eventID,
			Kind: "webhook", TargetKey: "k", Status: deliveryledger.DeliverySucceeded,
			NextAttemptAt: old, CreatedAt: old, UpdatedAt: old,
		})
		receipts = append(receipts, deliveryledger.ConsumerReceipt{
			EventID: eventID, TenantID: tenantID, Topic: "audit", EventType: mq.EventAuditLogged,
			PayloadHash: "h", Status: deliveryledger.ReceiptAudited, CreatedAt: old, CompletedAt: &old,
		})
		outbox = append(outbox, uow.Outbox{
			ID: eventID, TenantID: tenantID, Topic: "audit", EventJSON: r22EventJSON(t, eventID, tenantID, old),
			CreatedAt: old, AvailableAt: old, PublishedAt: &oldPublished,
		})
		operations = append(operations, uow.Operation{
			ID: fmt.Sprintf("op_perf_%s_%d", suffix, i), TenantID: tenantID, IdentityTenantID: tenantID,
			ActorID: "u_actor", Action: "user.update", InputHash: "in", ResultJSON: `{}`, PolicyVersion: 1, CreatedAt: old,
		})
	}
	for _, seed := range []struct {
		label string
		rows  any
	}{
		{"delivery_records", &deliveries},
		{"consumer_receipts", &receipts},
		{"outbox_events", &outbox},
		{"operation_records", &operations},
	} {
		if err := gdb.CreateInBatches(seed.rows, 1000).Error; err != nil {
			t.Fatalf("seed %s: %v", seed.label, err)
		}
	}
	before := r22TableSizes(t, gdb, driver)
	sweeper, err := deliveryledger.NewRetentionSweeper(
		deliveryledger.NewGormRetentionStore(db.New(gdb)), 24*time.Hour, 500, time.Hour,
	)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	report, err := sweeper.SweepOnce(context.Background())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if report.Total() != int64(rows*4) {
		t.Fatalf("swept %d rows, want %d", report.Total(), rows*4)
	}
	after := r22TableSizes(t, gdb, driver)
	t.Logf("rows=%d elapsed=%s report=%+v sizes_before=%v sizes_after=%v", rows, elapsed, report, before, after)
}

func r22TableSizes(t *testing.T, gdb *gorm.DB, driver string) map[string]string {
	t.Helper()
	out := map[string]string{}
	tables := []string{"delivery_records", "consumer_receipts", "outbox_events", "operation_records"}
	if driver == "mysql" {
		for _, table := range tables {
			var row struct {
				DataLength  int64
				IndexLength int64
			}
			err := gdb.Raw(
				"SELECT data_length AS data_length, index_length AS index_length FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?",
				table,
			).Scan(&row).Error
			if err == nil {
				out[table] = fmt.Sprintf("data=%d,index=%d", row.DataLength, row.IndexLength)
			}
		}
		return out
	}
	for _, table := range tables {
		var total int64
		if err := gdb.Raw("SELECT pg_total_relation_size(?)", table).Row().Scan(&total); err == nil {
			out[table] = fmt.Sprintf("total=%d", total)
		}
	}
	return out
}
