package consumer_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// fakeClaimStore keeps the claim decision testable without a database.
type fakeClaimStore struct {
	receipts  map[string]deliveryledger.ConsumerReceipt
	conflicts int
}

func (f *fakeClaimStore) FindReceipt(_ context.Context, eventID string) (deliveryledger.ConsumerReceipt, error) {
	receipt, ok := f.receipts[eventID]
	if !ok {
		return deliveryledger.ConsumerReceipt{}, gorm.ErrRecordNotFound
	}
	return receipt, nil
}

func (f *fakeClaimStore) CreateReceipt(_ context.Context, receipt deliveryledger.ConsumerReceipt) error {
	f.receipts[receipt.EventID] = receipt
	return nil
}

func (f *fakeClaimStore) MarkConflict(_ context.Context, eventID, reason string) error {
	receipt := f.receipts[eventID]
	receipt.Status = deliveryledger.ReceiptConflict
	receipt.LastError = &reason
	completed := time.Now().UTC()
	receipt.CompletedAt = &completed
	f.receipts[eventID] = receipt
	f.conflicts++
	return nil
}

func TestClaimEventNewDuplicateConflictAndFallback(t *testing.T) {
	ctx := context.Background()
	store := &fakeClaimStore{receipts: map[string]deliveryledger.ConsumerReceipt{}}
	envelope := mq.Event{
		ID: "evt_stable", Type: mq.EventAuditLogged, TenantID: "t_1",
		Payload:    json.RawMessage(`{"action":"login"}`),
		OccurredAt: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
	}
	auditClaim := deliveryledger.Claim{Envelope: envelope, Topic: "audit", Status: deliveryledger.ReceiptAudited}

	created, err := deliveryledger.ClaimEvent(ctx, store, auditClaim)
	if err != nil || created.State != deliveryledger.ClaimNew || created.EventID != envelope.ID {
		t.Fatalf("new claim = %+v, err = %v", created, err)
	}
	receipt := store.receipts[envelope.ID]
	if receipt.Status != deliveryledger.ReceiptAudited || receipt.PayloadHash == "" || receipt.CompletedAt == nil {
		t.Fatalf("receipt = %+v", receipt)
	}

	replayed, err := deliveryledger.ClaimEvent(ctx, store, auditClaim)
	if err != nil || replayed.State != deliveryledger.ClaimDuplicate {
		t.Fatalf("replay claim = %+v, err = %v", replayed, err)
	}
	if len(store.receipts) != 1 || store.conflicts != 0 {
		t.Fatalf("replay created receipts=%d conflicts=%d", len(store.receipts), store.conflicts)
	}

	changed := envelope
	changed.Payload = json.RawMessage(`{"action":"user.delete"}`)
	conflicted, err := deliveryledger.ClaimEvent(ctx, store, deliveryledger.Claim{
		Envelope: changed, Topic: "audit", Status: deliveryledger.ReceiptAudited,
	})
	if err != nil || conflicted.State != deliveryledger.ClaimConflict {
		t.Fatalf("conflict claim = %+v, err = %v", conflicted, err)
	}
	if store.receipts[envelope.ID].Status != deliveryledger.ReceiptConflict || store.conflicts != 1 {
		t.Fatalf("conflict receipt = %+v, conflicts = %d", store.receipts[envelope.ID], store.conflicts)
	}
	if len(store.receipts) != 1 {
		t.Fatalf("conflict must reuse the receipt, receipts = %d", len(store.receipts))
	}
	if deliveryledger.ErrReceiptConflict == nil {
		t.Fatal("dispatcher conflict signal missing")
	}

	// The single fallback: an absent envelope ID resolves to the same
	// deterministic fingerprint for both the claim and the dispatcher.
	noID := envelope
	noID.ID = ""
	fallback, err := deliveryledger.ClaimID(noID)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := deliveryledger.EventFingerprint(noID)
	if err != nil {
		t.Fatal(err)
	}
	if fallback != expected || fallback == "" {
		t.Fatalf("fallback = %q, fingerprint = %q", fallback, expected)
	}
	deliveryClaim := deliveryledger.Claim{Envelope: noID, Topic: mq.EventAuditLogged, Status: deliveryledger.ReceiptDelivering}
	first, err := deliveryledger.ClaimEvent(ctx, store, deliveryClaim)
	if err != nil || first.State != deliveryledger.ClaimNew || first.EventID != fallback {
		t.Fatalf("fallback claim = %+v, err = %v", first, err)
	}
	if store.receipts[fallback].Status != deliveryledger.ReceiptDelivering {
		t.Fatalf("delivery receipt = %+v", store.receipts[fallback])
	}
	again, err := deliveryledger.ClaimEvent(ctx, store, deliveryClaim)
	if err != nil || again.State != deliveryledger.ClaimDuplicate {
		t.Fatalf("fallback replay = %+v, err = %v", again, err)
	}
	if len(store.receipts) != 2 {
		t.Fatalf("fallback replay created a new receipt: %d", len(store.receipts))
	}
}

// TestClaimDeliveryEnvelopeMustNotMutateDerivedID 固定 CORE-11 的不变量：
// 无 ID 信封的审计收据与投递计划必须使用同一份原始信封指纹；把推导出的 ID
// 回写进信封会让计划侧判冲突并隔离收据。
func TestClaimDeliveryEnvelopeMustNotMutateDerivedID(t *testing.T) {
	ctx := context.Background()
	store := &fakeClaimStore{receipts: map[string]deliveryledger.ConsumerReceipt{}}
	noID := mq.Event{
		Type: mq.EventAuditLogged, TenantID: "t_1",
		Payload:    json.RawMessage(`{"action":"login"}`),
		OccurredAt: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
	}
	audited, err := deliveryledger.ClaimEvent(ctx, store, deliveryledger.Claim{
		Envelope: noID, Topic: "audit", Status: deliveryledger.ReceiptAudited,
	})
	if err != nil || audited.State != deliveryledger.ClaimNew {
		t.Fatalf("audit claim = %+v, err = %v", audited, err)
	}
	planned, err := deliveryledger.ClaimEvent(ctx, store, deliveryledger.Claim{
		Envelope: noID, Topic: mq.EventAuditLogged, Status: deliveryledger.ReceiptDelivering,
	})
	if err != nil || planned.State != deliveryledger.ClaimDuplicate || planned.EventID != audited.EventID {
		t.Fatalf("delivery claim = %+v, err = %v", planned, err)
	}
	if store.conflicts != 0 {
		t.Fatalf("untouched envelope must not conflict, conflicts = %d", store.conflicts)
	}
	mutated := noID
	mutated.ID = audited.EventID
	conflicted, err := deliveryledger.ClaimEvent(ctx, store, deliveryledger.Claim{
		Envelope: mutated, Topic: mq.EventAuditLogged, Status: deliveryledger.ReceiptDelivering,
	})
	if err != nil || conflicted.State != deliveryledger.ClaimConflict {
		t.Fatalf("mutated envelope claim = %+v, err = %v", conflicted, err)
	}
}
