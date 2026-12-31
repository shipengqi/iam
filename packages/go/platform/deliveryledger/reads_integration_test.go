package deliveryledger_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func TestWebhookRecordsTenantScopeAndNullError(t *testing.T) {
	gdb, ctx, tenantID, _ := dbtest.New(t)
	ledger := deliveryledger.NewDeliveryStore(db.New(gdb))
	for _, tenant := range []string{tenantID, tenantID + "_other"} {
		event := mq.Event{
			ID: "evt_read_" + tenant, Type: mq.EventWebhook, TenantID: tenant,
			Payload: json.RawMessage(`{"test":true}`), OccurredAt: time.Now().UTC(),
		}
		target := deliveryledger.NewDeliveryTarget("webhook", "wh_shared|https://hooks.example.com")
		target.Target = "wh_shared"
		due, err := ledger.Plan(ctx, event, []deliveryledger.DeliveryTarget{target})
		if err != nil || len(due) != 1 {
			t.Fatalf("plan for %s: %v, %v", tenant, due, err)
		}
		if err := ledger.Mark(ctx, due[0], deliveryledger.DeliverySucceeded, nil); err != nil {
			t.Fatal(err)
		}
		if tenant != tenantID {
			t.Cleanup(func() {
				gdb.Where("tenant_id = ?", tenant).Delete(&deliveryledger.DeliveryRecord{})
				gdb.Where("tenant_id = ?", tenant).Delete(&deliveryledger.ConsumerReceipt{})
			})
		}
	}
	for _, limit := range []int{0, 1, 201} {
		rows, err := ledger.WebhookRecords(ctx, "wh_shared", limit)
		if err != nil || len(rows) != 1 || rows[0].TenantID != tenantID || rows[0].LastError != nil || rows[0].Status != deliveryledger.DeliverySucceeded {
			t.Fatalf("tenant-scoped read limit %d: %+v, %v", limit, rows, err)
		}
	}
	if _, err := ledger.WebhookRecords(context.Background(), "wh_shared", 50); err == nil {
		t.Fatal("read without tenant context succeeded")
	}
	rows, err := ledger.WebhookRecords(domain.WithTenant(context.Background(), tenantID+"_absent"), "wh_shared", 50)
	if err != nil || len(rows) != 0 {
		t.Fatalf("absent tenant read: %+v, %v", rows, err)
	}
}
