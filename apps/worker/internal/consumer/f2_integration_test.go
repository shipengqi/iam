package consumer_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func auditEnvelope(t *testing.T, audit notify.AuditEvent) mq.Event {
	t.Helper()
	body, err := json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	return mq.Event{
		ID: audit.ID, Type: mq.EventAuditLogged, TenantID: audit.TenantID,
		Payload: body, OccurredAt: audit.OccurredAt,
	}
}

func TestF2AuditChainConcurrencyAndReceipts(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	sink := consumer.NewGormAuditSink(store)

	const total = 12
	events := make([]notify.AuditEvent, total)
	envelopes := make([]mq.Event, total)
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for i := 0; i < total; i++ {
		events[i] = notify.AuditEvent{
			ID: fmt.Sprintf("f2_chain_%s_%02d", tenant, i), TenantID: tenant,
			ActorID: "u_actor", Action: "login", Resource: "auth", Outcome: "success",
			OccurredAt: time.Now().UTC().Add(time.Duration(i) * time.Millisecond),
			Details:    map[string]any{"n": i},
		}
		envelopes[i] = auditEnvelope(t, events[i])
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- sink.SaveAudit(ctx, events[i], envelopes[i])
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal("concurrent audit insert:", err)
		}
	}

	var rows []domain.AuditLog
	if err := gdb.Where("tenant_id = ?", tenant).Order("sequence").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if len(rows) != total {
		t.Fatalf("audit rows = %d, want %d", len(rows), total)
	}
	for i, row := range rows {
		if row.Sequence != int64(i+1) {
			t.Fatalf("row %d sequence = %d", i, row.Sequence)
		}
	}

	chain := auditchain.New(store, nil)
	head, err := chain.Verify(ctx, tenant)
	if err != nil {
		t.Fatal("linear chain verification:", err)
	}
	if head.Sequence != total {
		t.Fatalf("head sequence = %d, want %d", head.Sequence, total)
	}

	first := events[0]
	if err := sink.SaveAudit(ctx, first, envelopes[0]); err != nil {
		t.Fatal("duplicate delivery:", err)
	}
	changed := first
	changed.Action = "user.delete"
	if err := sink.SaveAudit(ctx, changed, auditEnvelope(t, changed)); !errors.Is(err, deliveryledger.ErrReceiptConflict) {
		t.Fatalf("same ID with different content: err=%v", err)
	}

	var count int64
	_ = gdb.Model(&domain.AuditLog{}).Where("tenant_id = ?", tenant).Count(&count).Error
	if count != total {
		t.Fatalf("duplicate/conflict inserted audit rows: %d", count)
	}
	var receipts []deliveryledger.ConsumerReceipt
	if err := gdb.Where("tenant_id = ?", tenant).Find(&receipts).Error; err != nil {
		t.Fatal(err)
	}
	if len(receipts) != total {
		t.Fatalf("receipts = %d, want %d (conflict reuses the original receipt)", len(receipts), total)
	}
	var conflicts int
	for _, receipt := range receipts {
		if receipt.Status == deliveryledger.ReceiptConflict {
			conflicts++
		}
	}
	if conflicts != 1 {
		t.Fatalf("conflict receipts = %d", conflicts)
	}
}

func TestF2DeliveryRecordsAreIndependent(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	var okHits, failHits atomic.Int32
	okServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		okHits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer okServer.Close()
	failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if failHits.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer failServer.Close()

	webhooks := &fakeWebhookStore{subs: []consumer.WebhookSubscription{
		{ID: "f2_ok", TenantID: tenant, URL: okServer.URL, Secret: "s", Events: []string{"*"}},
		{ID: "f2_fail", TenantID: tenant, URL: failServer.URL, Secret: "s", Events: []string{"*"}},
	}}
	deliveries := deliveryledger.NewDeliveryStore(store)
	d := &consumer.Dispatcher{
		Audit:      consumer.NewGormAuditSink(store),
		Webhooks:   webhooks,
		Deliverer:  consumer.NewDeliverer(okServer.Client(), 1, 0),
		Deliveries: deliveries,
	}
	audit := notify.AuditEvent{
		ID: "f2_delivery_" + tenant, TenantID: tenant, ActorID: "u_actor",
		Action: "login", Resource: "auth", Outcome: "success", OccurredAt: time.Now().UTC(),
	}
	event := auditEnvelope(t, audit)
	if err := d.Handle(ctx, event); err == nil {
		t.Fatal("failed webhook must surface for MQ retry")
	}
	if okHits.Load() != 1 || failHits.Load() != 1 {
		t.Fatalf("first pass hits ok=%d fail=%d", okHits.Load(), failHits.Load())
	}
	records, err := deliveries.Records(ctx, tenant, event.ID)
	if err != nil || len(records) != 2 {
		t.Fatalf("delivery records=%d err=%v", len(records), err)
	}
	for _, record := range records {
		switch record.Kind {
		case "webhook":
			if record.Target == "f2_ok" && record.Status != deliveryledger.DeliverySucceeded {
				t.Fatalf("succeeded target status=%s", record.Status)
			}
			if record.Target == "f2_fail" && record.Status != deliveryledger.DeliveryFailed {
				t.Fatalf("failed target status=%s", record.Status)
			}
		default:
			t.Fatalf("unexpected delivery kind %s", record.Kind)
		}
	}

	if err := d.Handle(ctx, event); err == nil {
		t.Fatal("premature redelivery must stay unacknowledged")
	}
	if okHits.Load() != 1 || failHits.Load() != 1 {
		t.Fatalf("premature redelivery made external calls ok=%d fail=%d", okHits.Load(), failHits.Load())
	}

	if err := gdb.Exec("UPDATE delivery_records SET next_attempt_at = ? WHERE tenant_id = ? AND target = ?",
		time.Now().UTC().Add(-time.Second), tenant, "f2_fail").Error; err != nil {
		t.Fatal(err)
	}
	if err := d.Handle(ctx, event); err != nil {
		t.Fatal("retry when due:", err)
	}
	if okHits.Load() != 1 || failHits.Load() != 2 {
		t.Fatalf("final hits ok=%d fail=%d", okHits.Load(), failHits.Load())
	}
	records, err = deliveries.Records(ctx, tenant, event.ID)
	if err != nil || len(records) != 2 {
		t.Fatalf("records after retry=%d err=%v", len(records), err)
	}
	for _, record := range records {
		if record.Status != deliveryledger.DeliverySucceeded {
			t.Fatalf("final delivery status=%s", record.Status)
		}
	}

	changed := auditEnvelope(t, notify.AuditEvent{
		ID: audit.ID, TenantID: tenant, ActorID: "u_actor",
		Action: "user.delete", Outcome: "success", OccurredAt: audit.OccurredAt,
	})
	if err := d.Handle(ctx, changed); err != nil {
		t.Fatalf("conflicting event must be acknowledged without side effects: %v", err)
	}
	if okHits.Load() != 1 || failHits.Load() != 2 {
		t.Fatal("conflicting event triggered external delivery")
	}
	var receipt deliveryledger.ConsumerReceipt
	if err := gdb.First(&receipt, "event_id = ?", event.ID).Error; err != nil {
		t.Fatal(err)
	}
	if receipt.Status != deliveryledger.ReceiptConflict {
		t.Fatalf("receipt status=%s", receipt.Status)
	}
}

func TestF2DeliveryPlanTenantScopeAttemptCapAndOrphan(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	deliveries := deliveryledger.NewDeliveryStore(store)
	deliveries.MaxAttempts = 2
	now := time.Now().UTC()

	target := deliveryledger.NewDeliveryTarget("webhook", "wh_active|https://example.test/x")
	orphanTarget := deliveryledger.NewDeliveryTarget("webhook", "wh_old|https://example.test/x")
	event := mq.Event{
		ID: "f2_scope_" + tenant, Type: mq.EventAuditLogged, TenantID: tenant,
		Payload: json.RawMessage(`{}`), OccurredAt: now,
	}
	otherTenant := "other_" + tenant
	for _, row := range []deliveryledger.DeliveryRecord{
		{
			ID: "0_other_" + tenant, TenantID: otherTenant, EventID: event.ID,
			Kind: "webhook", TargetKey: target.TargetKey, Target: "wh_other",
			Status: deliveryledger.DeliveryPending, NextAttemptAt: now.Add(-time.Minute),
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "orphan_" + tenant, TenantID: tenant, EventID: event.ID,
			Kind: "webhook", TargetKey: orphanTarget.TargetKey, Target: "wh_old",
			Status: deliveryledger.DeliveryFailed, Attempts: 1, NextAttemptAt: now.Add(-time.Minute),
			CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "active_" + tenant, TenantID: tenant, EventID: event.ID,
			Kind: "webhook", TargetKey: target.TargetKey, Target: "wh_active",
			Status: deliveryledger.DeliveryPending, NextAttemptAt: now.Add(-time.Minute),
			CreatedAt: now, UpdatedAt: now,
		},
	} {
		row := row
		if err := gdb.Create(&row).Error; err != nil {
			t.Fatal("create delivery fixture:", err)
		}
	}

	due, err := deliveries.Plan(ctx, event, []deliveryledger.DeliveryTarget{target})
	if err != nil {
		t.Fatal("plan:", err)
	}
	if len(due) != 1 || due[0].ID != "active_"+tenant || due[0].TenantID != tenant {
		t.Fatalf("due = %+v, want only tenant-scoped active target", due)
	}
	records, err := deliveries.Records(ctx, tenant, event.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		if record.Target == "wh_old" && record.Status != deliveryledger.DeliveryCancelled {
			t.Fatalf("orphan status = %s, want cancelled", record.Status)
		}
	}
	var other deliveryledger.DeliveryRecord
	if err := gdb.First(&other, "id = ?", "0_other_"+tenant).Error; err != nil {
		t.Fatal(err)
	}
	if other.Status != deliveryledger.DeliveryPending {
		t.Fatalf("other tenant record was mutated: %+v", other)
	}

	// First failed attempt stays retryable (attempts=1 < MaxAttempts=2).
	if err := deliveries.Mark(ctx, due[0], deliveryledger.DeliveryFailed, errors.New("first failure")); err != nil {
		t.Fatal("mark first failure:", err)
	}
	if err := gdb.Exec("UPDATE delivery_records SET next_attempt_at = ? WHERE id = ?",
		now.Add(-time.Second), due[0].ID).Error; err != nil {
		t.Fatal(err)
	}
	due, err = deliveries.Plan(ctx, event, []deliveryledger.DeliveryTarget{target})
	if err != nil || len(due) != 1 {
		t.Fatalf("retry due = %+v, err = %v", due, err)
	}
	// Second failure reaches the cap and becomes terminal.
	if err := deliveries.Mark(ctx, due[0], deliveryledger.DeliveryFailed, errors.New("second failure")); err != nil {
		t.Fatal("mark second failure:", err)
	}
	records, err = deliveries.Records(ctx, tenant, event.ID)
	if err != nil || len(records) != 2 {
		t.Fatalf("records = %+v, err = %v", records, err)
	}
	for _, record := range records {
		status := deliveryledger.DeliveryCancelled
		if record.ID == due[0].ID {
			status = deliveryledger.DeliveryAbandoned
		}
		if record.Status != status {
			t.Fatalf("record %s status = %s, want %s", record.ID, record.Status, status)
		}
	}
	pending, err := deliveries.Pending(ctx, tenant, event.ID)
	if err != nil || pending != 0 {
		t.Fatalf("pending = %d, err = %v, want 0", pending, err)
	}
	// Terminal rows are neither due nor pending on later redelivery.
	if err := gdb.Exec("UPDATE delivery_records SET next_attempt_at = ? WHERE tenant_id = ?",
		now.Add(-time.Second), tenant).Error; err != nil {
		t.Fatal(err)
	}
	due, err = deliveries.Plan(ctx, event, []deliveryledger.DeliveryTarget{target})
	if err != nil || len(due) != 0 {
		t.Fatalf("terminal records became due: %+v, err = %v", due, err)
	}
}

func TestF2CheckpointDetectsRewrite(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	store := db.New(gdb)
	sink := consumer.NewGormAuditSink(store)
	signer, err := auditchain.NewHMACCheckpointSigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		event := notify.AuditEvent{
			ID: fmt.Sprintf("f2_cp_%s_%d", tenant, i), TenantID: tenant,
			ActorID: "u_actor", Action: "login", Resource: "auth", Outcome: "success",
			OccurredAt: time.Now().UTC().Add(time.Duration(i) * time.Millisecond),
		}
		if err := sink.SaveAudit(ctx, event, auditEnvelope(t, event)); err != nil {
			t.Fatal(err)
		}
	}
	chain := auditchain.New(store, signer)
	checkpoint, err := chain.ExportCheckpoint(ctx, tenant)
	if err != nil {
		t.Fatal("export checkpoint:", err)
	}
	if len(checkpoint.Signature) != 64 || checkpoint.Sequence != 2 {
		t.Fatalf("checkpoint = %+v", checkpoint)
	}
	if _, err := chain.VerifyCheckpoint(ctx, tenant); err != nil {
		t.Fatal("verify checkpoint:", err)
	}

	if err := gdb.Model(&domain.AuditLog{}).Where("event_id = ?", "f2_cp_"+tenant+"_0").
		Update("target", "rewritten").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := chain.Verify(ctx, tenant); err == nil {
		t.Fatal("tampered chain must fail verification")
	}
	if _, err := chain.VerifyCheckpoint(ctx, tenant); err == nil {
		t.Fatal("tampered history must fail signed checkpoint verification")
	}
}
