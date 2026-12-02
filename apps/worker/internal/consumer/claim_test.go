package consumer_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"gorm.io/gorm"
)

// fakeClaimStore keeps the claim decision testable without a database.
type fakeClaimStore struct {
	receipts  map[string]consumer.ConsumerReceipt
	conflicts int
}

func (f *fakeClaimStore) FindReceipt(_ context.Context, eventID string) (consumer.ConsumerReceipt, error) {
	receipt, ok := f.receipts[eventID]
	if !ok {
		return consumer.ConsumerReceipt{}, gorm.ErrRecordNotFound
	}
	return receipt, nil
}

func (f *fakeClaimStore) CreateReceipt(_ context.Context, receipt consumer.ConsumerReceipt) error {
	f.receipts[receipt.EventID] = receipt
	return nil
}

func (f *fakeClaimStore) MarkConflict(_ context.Context, eventID, reason string) error {
	receipt := f.receipts[eventID]
	receipt.Status = consumer.ReceiptConflict
	receipt.LastError = &reason
	completed := time.Now().UTC()
	receipt.CompletedAt = &completed
	f.receipts[eventID] = receipt
	f.conflicts++
	return nil
}

func TestClaimEventNewDuplicateConflictAndFallback(t *testing.T) {
	ctx := context.Background()
	store := &fakeClaimStore{receipts: map[string]consumer.ConsumerReceipt{}}
	envelope := mq.Event{
		ID: "evt_stable", Type: mq.EventAuditLogged, TenantID: "t_1",
		Payload:    json.RawMessage(`{"action":"login"}`),
		OccurredAt: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
	}
	auditClaim := consumer.Claim{Envelope: envelope, Topic: "audit", Status: consumer.ReceiptAudited}

	created, err := consumer.ClaimEvent(ctx, store, auditClaim)
	if err != nil || created.State != consumer.ClaimNew || created.EventID != envelope.ID {
		t.Fatalf("new claim = %+v, err = %v", created, err)
	}
	receipt := store.receipts[envelope.ID]
	if receipt.Status != consumer.ReceiptAudited || receipt.PayloadHash == "" || receipt.CompletedAt == nil {
		t.Fatalf("receipt = %+v", receipt)
	}

	replayed, err := consumer.ClaimEvent(ctx, store, auditClaim)
	if err != nil || replayed.State != consumer.ClaimDuplicate {
		t.Fatalf("replay claim = %+v, err = %v", replayed, err)
	}
	if len(store.receipts) != 1 || store.conflicts != 0 {
		t.Fatalf("replay created receipts=%d conflicts=%d", len(store.receipts), store.conflicts)
	}

	changed := envelope
	changed.Payload = json.RawMessage(`{"action":"user.delete"}`)
	conflicted, err := consumer.ClaimEvent(ctx, store, consumer.Claim{
		Envelope: changed, Topic: "audit", Status: consumer.ReceiptAudited,
	})
	if err != nil || conflicted.State != consumer.ClaimConflict {
		t.Fatalf("conflict claim = %+v, err = %v", conflicted, err)
	}
	if store.receipts[envelope.ID].Status != consumer.ReceiptConflict || store.conflicts != 1 {
		t.Fatalf("conflict receipt = %+v, conflicts = %d", store.receipts[envelope.ID], store.conflicts)
	}
	if len(store.receipts) != 1 {
		t.Fatalf("conflict must reuse the receipt, receipts = %d", len(store.receipts))
	}
	if consumer.ErrReceiptConflict == nil {
		t.Fatal("dispatcher conflict signal missing")
	}

	// The single fallback: an absent envelope ID resolves to the same
	// deterministic fingerprint for both the claim and the dispatcher.
	noID := envelope
	noID.ID = ""
	fallback, err := consumer.ClaimID(noID)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := consumer.EventFingerprint(noID)
	if err != nil {
		t.Fatal(err)
	}
	if fallback != expected || fallback == "" {
		t.Fatalf("fallback = %q, fingerprint = %q", fallback, expected)
	}
	deliveryClaim := consumer.Claim{Envelope: noID, Topic: mq.EventAuditLogged, Status: consumer.ReceiptDelivering}
	first, err := consumer.ClaimEvent(ctx, store, deliveryClaim)
	if err != nil || first.State != consumer.ClaimNew || first.EventID != fallback {
		t.Fatalf("fallback claim = %+v, err = %v", first, err)
	}
	if store.receipts[fallback].Status != consumer.ReceiptDelivering {
		t.Fatalf("delivery receipt = %+v", store.receipts[fallback])
	}
	again, err := consumer.ClaimEvent(ctx, store, deliveryClaim)
	if err != nil || again.State != consumer.ClaimDuplicate {
		t.Fatalf("fallback replay = %+v, err = %v", again, err)
	}
	if len(store.receipts) != 2 {
		t.Fatalf("fallback replay created a new receipt: %d", len(store.receipts))
	}
}
