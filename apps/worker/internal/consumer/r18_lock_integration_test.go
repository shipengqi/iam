package consumer_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func holdConsumerTenantLock(t *testing.T, gdb *gorm.DB, tenantID string) func() {
	t.Helper()
	tx := gdb.Begin()
	if tx.Error != nil {
		t.Fatal(tx.Error)
	}
	var tenant domain.Tenant
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&tenant, "id = ?", tenantID).Error; err != nil {
		_ = tx.Rollback().Error
		t.Fatal(err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			if err := tx.Commit().Error; err != nil {
				t.Errorf("release tenant lock: %v", err)
			}
		})
	}
}

// TestR18DeliveryPlanIgnoresHeldTenantLock proves delivery planning no longer
// takes the tenant authority row lock: a held tenant lock must not block a
// target-bearing Plan, which previously contended with every same-tenant write.
func TestR18DeliveryPlanIgnoresHeldTenantLock(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	deliveries := deliveryledger.NewDeliveryStore(store)
	audit := notify.AuditEvent{
		ID: "r18_lock_" + tenant, TenantID: tenant, ActorID: "u_actor",
		Action: "login", Resource: "auth", Outcome: "success", OccurredAt: time.Now().UTC(),
	}
	event := auditEnvelope(t, audit)
	target := deliveryledger.NewDeliveryTarget("webhook", "wh_r18|https://example.invalid/hook")

	release := holdConsumerTenantLock(t, gdb, tenant)
	defer release()
	type planResult struct {
		due []deliveryledger.DeliveryRecord
		err error
	}
	done := make(chan planResult, 1)
	start := time.Now()
	go func() {
		due, err := deliveries.Plan(ctx, event, []deliveryledger.DeliveryTarget{target})
		done <- planResult{due: due, err: err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("Plan: %v", res.err)
		}
		if len(res.due) != 1 || res.due[0].TargetKey != target.TargetKey {
			t.Fatalf("due = %+v, want one planned target", res.due)
		}
		t.Logf("delivery Plan completed in %s while tenant row lock was held", time.Since(start))
	case <-time.After(2 * time.Second):
		release()
		<-done
		t.Fatal("delivery Plan waited for the tenant authority row lock")
	}
	release()
}

// TestR18EmptyPlanFastPathAndLegacyPending covers the no-target path: a
// matching receipt with no pending records is a read-only no-op, while legacy
// pending records are still cancelled and conflicts/missing receipts still take
// the locked claim path.
func TestR18EmptyPlanFastPathAndLegacyPending(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	sink := consumer.NewGormAuditSink(store)
	deliveries := deliveryledger.NewDeliveryStore(store)
	audit := notify.AuditEvent{
		ID: "r18_empty_" + tenant, TenantID: tenant, ActorID: "u_actor",
		Action: "login", Resource: "auth", Outcome: "success", OccurredAt: time.Now().UTC(),
	}
	event := auditEnvelope(t, audit)
	if err := sink.SaveAudit(ctx, audit, event); err != nil {
		t.Fatal("seed audit receipt:", err)
	}
	due, err := deliveries.Plan(ctx, event, nil)
	if err != nil || len(due) != 0 {
		t.Fatalf("empty plan fast path due=%+v err=%v", due, err)
	}

	now := time.Now().UTC()
	legacy := deliveryledger.DeliveryRecord{
		ID: "r18_legacy_" + tenant, TenantID: tenant, EventID: event.ID,
		Kind: "webhook", TargetKey: "legacy-target-key", Target: "wh_legacy",
		Status: deliveryledger.DeliveryFailed, Attempts: 1,
		NextAttemptAt: now.Add(-time.Minute), CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(&legacy).Error; err != nil {
		t.Fatal("seed legacy pending record:", err)
	}
	due, err = deliveries.Plan(ctx, event, nil)
	if err != nil || len(due) != 0 {
		t.Fatalf("empty plan with legacy pending due=%+v err=%v", due, err)
	}
	var stored deliveryledger.DeliveryRecord
	if err := gdb.First(&stored, "id = ?", legacy.ID).Error; err != nil {
		t.Fatal(err)
	}
	if stored.Status != deliveryledger.DeliveryCancelled {
		t.Fatalf("legacy record status = %s, want cancelled", stored.Status)
	}

	conflicted := audit
	conflicted.Action = "user.delete"
	if _, err := deliveries.Plan(ctx, auditEnvelope(t, conflicted), nil); !errors.Is(err, deliveryledger.ErrReceiptConflict) {
		t.Fatalf("conflicting empty plan err = %v, want ErrReceiptConflict", err)
	}
	var receipt deliveryledger.ConsumerReceipt
	if err := gdb.First(&receipt, "event_id = ?", event.ID).Error; err != nil {
		t.Fatal(err)
	}
	if receipt.Status != deliveryledger.ReceiptConflict {
		t.Fatalf("receipt status = %s, want conflict", receipt.Status)
	}

	fresh := notify.AuditEvent{
		ID: "r18_fresh_" + tenant, TenantID: tenant, ActorID: "u_actor",
		Action: "login", Resource: "auth", Outcome: "success", OccurredAt: now,
	}
	freshEvent := auditEnvelope(t, fresh)
	if _, err := deliveries.Plan(ctx, freshEvent, nil); err != nil {
		t.Fatalf("empty plan without receipt: %v", err)
	}
	var freshReceipt deliveryledger.ConsumerReceipt
	if err := gdb.First(&freshReceipt, "event_id = ?", freshEvent.ID).Error; err != nil {
		t.Fatalf("missing receipt was not claimed: %v", err)
	}
	if freshReceipt.Status != deliveryledger.ReceiptDelivering {
		t.Fatalf("fresh receipt status = %s, want delivering", freshReceipt.Status)
	}
}

// TestR18ConcurrentDeliveryPlansForSameEventSerialize exercises concurrent
// first plans of one event: the receipt row lock keeps a single receipt and a
// single delivery record, and every planner observes the same due record.
func TestR18ConcurrentDeliveryPlansForSameEventSerialize(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	deliveries := deliveryledger.NewDeliveryStore(store)
	audit := notify.AuditEvent{
		ID: "r18_concurrent_" + tenant, TenantID: tenant, ActorID: "u_actor",
		Action: "login", Resource: "auth", Outcome: "success", OccurredAt: time.Now().UTC(),
	}
	event := auditEnvelope(t, audit)
	target := deliveryledger.NewDeliveryTarget("webhook", "wh_concurrent|https://example.invalid/hook")
	const total = 8
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, total)
	ids := make(chan string, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			due, err := deliveries.Plan(ctx, event, []deliveryledger.DeliveryTarget{target})
			if err != nil {
				errs <- err
				return
			}
			if len(due) != 1 {
				errs <- errors.New("unexpected due count")
				return
			}
			ids <- due[0].ID
			errs <- nil
		}()
	}
	wg.Wait()
	close(errs)
	close(ids)
	t.Logf("R18 same-event plans: %d concurrent calls serialized in %s", total, time.Since(start))
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Plan: %v", err)
		}
	}
	seen := map[string]bool{}
	for id := range ids {
		seen[id] = true
	}
	if len(seen) != 1 {
		t.Fatalf("due record IDs = %v, want one shared record", seen)
	}
	var receipts int64
	if err := gdb.Model(&deliveryledger.ConsumerReceipt{}).Where("event_id = ?", event.ID).Count(&receipts).Error; err != nil {
		t.Fatal(err)
	}
	if receipts != 1 {
		t.Fatalf("receipts = %d, want 1", receipts)
	}
	records, err := deliveries.Records(ctx, tenant, event.ID)
	if err != nil || len(records) != 1 {
		t.Fatalf("delivery records = %d err=%v, want 1", len(records), err)
	}
}
