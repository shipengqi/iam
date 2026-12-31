package consumer_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

type fakeLockingClaimStore struct {
	fakeClaimStore
	lockCalls int
}

func (f *fakeLockingClaimStore) LockReceipt(_ context.Context, entry deliveryledger.ConsumerReceipt) (deliveryledger.ConsumerReceipt, bool, error) {
	f.lockCalls++
	if existing, ok := f.receipts[entry.EventID]; ok {
		return existing, false, nil
	}
	f.receipts[entry.EventID] = entry
	return entry, true, nil
}

func TestR18ClaimEventLockedDecisions(t *testing.T) {
	ctx := context.Background()
	store := &fakeLockingClaimStore{fakeClaimStore: fakeClaimStore{receipts: map[string]deliveryledger.ConsumerReceipt{}}}
	envelope := mq.Event{
		ID: "evt_r18", Type: mq.EventAuditLogged, TenantID: "t_1",
		Payload:    json.RawMessage(`{"action":"login"}`),
		OccurredAt: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
	}
	claim := deliveryledger.Claim{Envelope: envelope, Topic: "audit", Status: deliveryledger.ReceiptDelivering}

	created, err := deliveryledger.ClaimEventLocked(ctx, store, claim)
	if err != nil || created.State != deliveryledger.ClaimNew || created.EventID != envelope.ID {
		t.Fatalf("locked new claim = %+v, err = %v", created, err)
	}
	replayed, err := deliveryledger.ClaimEventLocked(ctx, store, claim)
	if err != nil || replayed.State != deliveryledger.ClaimDuplicate {
		t.Fatalf("locked replay claim = %+v, err = %v", replayed, err)
	}
	changed := envelope
	changed.Payload = json.RawMessage(`{"action":"user.delete"}`)
	conflicted, err := deliveryledger.ClaimEventLocked(ctx, store, deliveryledger.Claim{Envelope: changed, Topic: "audit", Status: deliveryledger.ReceiptDelivering})
	if err != nil || conflicted.State != deliveryledger.ClaimConflict {
		t.Fatalf("locked conflict claim = %+v, err = %v", conflicted, err)
	}
	if store.lockCalls != 3 || store.conflicts != 1 || len(store.receipts) != 1 {
		t.Fatalf("lockCalls=%d conflicts=%d receipts=%d", store.lockCalls, store.conflicts, len(store.receipts))
	}
}

func TestR18ClaimEventLockedRequiresReceiptLocker(t *testing.T) {
	store := &fakeClaimStore{receipts: map[string]deliveryledger.ConsumerReceipt{}}
	_, err := deliveryledger.ClaimEventLocked(context.Background(), store, deliveryledger.Claim{
		Envelope: mq.Event{ID: "evt_plain", Type: mq.EventAuditLogged, TenantID: "t_1"},
		Topic:    "audit", Status: deliveryledger.ReceiptDelivering,
	})
	if err == nil {
		t.Fatal("ClaimEventLocked accepted a store without receipt locking")
	}
}
