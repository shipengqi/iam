package consumer_test

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/auditchain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
)

// TestF2ProductionDeliveryAndCheckpoint drives a separately running formal
// worker with real PostgreSQL, RabbitMQ and HTTP webhook receivers. It proves
// that a committed outbox event becomes a receipted audit row with a linear
// chain, that one failed webhook does not redo a successful target, and that a
// signed checkpoint can be verified against the stored chain.
func TestF2ProductionDeliveryAndCheckpoint(t *testing.T) {
	dsn := os.Getenv("F2_PROD_DB_DSN")
	if dsn == "" {
		t.Skip("F2_PROD_DB_DSN requires a separately running production worker")
	}
	rabbitURL := os.Getenv("F2_RABBITMQ_URL")
	if rabbitURL == "" {
		t.Skip("F2_RABBITMQ_URL requires a real broker")
	}
	t.Setenv("B1_DB_DSN", dsn)
	t.Setenv("B1_DB_DRIVER", "postgres")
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
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer failServer.Close()

	now := time.Now().UTC()
	for _, webhook := range []*domain.Webhook{
		{ID: "f2p_ok_" + tenant, TenantID: tenant, URL: okServer.URL, Events: `["*"]`, Secret: "s", Status: "active", CreatedAt: now},
		{ID: "f2p_fail_" + tenant, TenantID: tenant, URL: failServer.URL, Events: `["*"]`, Secret: "s", Status: "active", CreatedAt: now},
	} {
		if err := gdb.Create(webhook).Error; err != nil {
			t.Fatal("create webhook fixture:", err)
		}
	}

	audit := notify.AuditEvent{
		ID: "f2prod_" + tenant, TenantID: tenant, ActorID: "u_prod",
		Action: "login", Resource: "auth", Outcome: "success", OccurredAt: now,
	}
	envelope := auditEnvelope(t, audit)
	if err := outbox.NewWriter(store).Publish(ctx, "audit", envelope); err != nil {
		t.Fatal("commit audit outbox:", err)
	}

	waitF2(t, 20*time.Second, "audit row and receipt", func() bool {
		var count int64
		_ = gdb.Model(&domain.AuditLog{}).Where("event_id = ?", envelope.ID).Count(&count).Error
		var receipt deliveryledger.ConsumerReceipt
		_ = gdb.First(&receipt, "event_id = ?", envelope.ID).Error
		return count == 1 && receipt.Status == deliveryledger.ReceiptAudited
	})
	var auditRow domain.AuditLog
	if err := gdb.First(&auditRow, "event_id = ?", envelope.ID).Error; err != nil {
		t.Fatal(err)
	}
	if auditRow.Sequence < 1 || auditRow.ActorID != audit.ActorID || auditRow.Target != audit.Resource {
		t.Fatalf("audit row = %+v", auditRow)
	}
	chain := auditchain.New(store, nil)
	head, err := chain.Verify(ctx, tenant)
	if err != nil || head.Sequence != auditRow.Sequence {
		t.Fatalf("chain verify head=%+v err=%v", head, err)
	}

	deliveries := deliveryledger.NewDeliveryStore(store)
	waitF2(t, 20*time.Second, "two delivery records", func() bool {
		records, err := deliveries.Records(ctx, tenant, envelope.ID)
		return err == nil && len(records) == 2
	})
	// 独立 worker 先写入 delivery_records（pending），再异步调用目标并更新状态。
	// 等待终态而不是在记录出现的第一瞬间断言，避免把正常的队列延迟判成失败。
	waitF2(t, 20*time.Second, "webhook delivery outcomes", func() bool {
		current, err := deliveries.Records(ctx, tenant, envelope.ID)
		if err != nil || len(current) != 2 {
			return false
		}
		for _, record := range current {
			if record.Status == deliveryledger.DeliveryPending {
				return false
			}
		}
		return true
	})
	records, err := deliveries.Records(ctx, tenant, envelope.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		want := deliveryledger.DeliverySucceeded
		if record.Target == "f2p_fail_"+tenant {
			want = deliveryledger.DeliveryFailed
		}
		if record.Status != want {
			t.Fatalf("delivery %s status=%s want %s", record.Target, record.Status, want)
		}
	}

	rawKey := os.Getenv("F2_CHECKPOINT_KEY")
	if rawKey == "" {
		t.Skip("F2_CHECKPOINT_KEY requires an out-of-band checkpoint signing key")
	}
	key, err := base64.StdEncoding.DecodeString(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := auditchain.NewHMACCheckpointSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	signed := auditchain.New(store, signer)
	if _, err := signed.ExportCheckpoint(ctx, tenant); err != nil {
		t.Fatal("export checkpoint:", err)
	}
	if _, err := signed.VerifyCheckpoint(ctx, tenant); err != nil {
		t.Fatal("verify checkpoint:", err)
	}

	// Let the independent retry window elapse, then replay through the real
	// broker. The successful target must not be called a second time.
	waitF2(t, 10*time.Second, "failed target retry window", func() bool {
		for _, record := range records {
			if record.Status == deliveryledger.DeliveryFailed {
				return !record.NextAttemptAt.After(time.Now().UTC())
			}
		}
		return true
	})
	queue, err := mq.NewRabbitMQQueue(rabbitURL)
	if err != nil {
		t.Fatal("connect rabbitmq:", err)
	}
	defer queue.Close()
	if err := queue.Publish(ctx, "audit", envelope); err != nil {
		t.Fatal("replay audit envelope:", err)
	}
	waitF2(t, 20*time.Second, "failed target replay", func() bool { return failHits.Load() == 2 })
	if okHits.Load() != 1 {
		t.Fatalf("successful webhook was redelivered: ok=%d fail=%d", okHits.Load(), failHits.Load())
	}
	records, err = deliveries.Records(ctx, tenant, envelope.ID)
	if err != nil || len(records) != 2 {
		t.Fatalf("records after replay=%d err=%v", len(records), err)
	}
	for _, record := range records {
		if record.Status != deliveryledger.DeliverySucceeded {
			t.Fatalf("final delivery %s status=%s", record.Target, record.Status)
		}
	}
	var count int64
	_ = gdb.Model(&domain.AuditLog{}).Where("event_id = ?", envelope.ID).Count(&count).Error
	if count != 1 {
		t.Fatalf("replay duplicated audit rows: %d", count)
	}
	t.Logf("production worker: ok_hits=%d fail_hits=%d chain_sequence=%d", okHits.Load(), failHits.Load(), head.Sequence)
}

func waitF2(t *testing.T, timeout time.Duration, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(fmt.Sprintf("timed out waiting for %s", what))
}
