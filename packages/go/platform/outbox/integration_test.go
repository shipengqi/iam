package outbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/outbox"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

type recordingPublisher struct {
	mu     sync.Mutex
	events []mq.Event
	fail   int
}

func (p *recordingPublisher) Publish(_ context.Context, _ string, event mq.Event) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.fail > 0 {
		p.fail--
		return errors.New("broker unavailable")
	}
	p.events = append(p.events, event)
	return nil
}
func (p *recordingPublisher) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.events)
}

func dbFrom(gdb *gorm.DB) *db.Store { return db.New(gdb) }

func tenantStats(t *testing.T, gdb *gorm.DB, tid string) (pending, published, dead int64) {
	t.Helper()
	if err := gdb.Model(&uow.Outbox{}).Where("tenant_id = ? AND published_at IS NULL", tid).Count(&pending).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&uow.Outbox{}).Where("tenant_id = ? AND published_at IS NOT NULL", tid).Count(&published).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Model(&outbox.DeadLetter{}).Where("tenant_id = ?", tid).Count(&dead).Error; err != nil {
		t.Fatal(err)
	}
	return
}

func TestF1OutboxWriterRelayAndDLQ(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	store := dbFrom(gdb)
	writer := outbox.NewWriter(store)
	event := mq.Event{
		ID: "f1_" + tid, Type: mq.EventAuditLogged, TenantID: tid,
		Payload:    json.RawMessage(`{"action":"login","outcome":"success"}`),
		OccurredAt: time.Now().UTC(),
	}
	if err := writer.Publish(ctx, "audit", event); err != nil {
		t.Fatal("writer:", err)
	}
	var count int64
	if err := gdb.Model(&uow.Outbox{}).Where("id = ?", event.ID).Count(&count).Error; err != nil || count != 1 {
		t.Fatalf("outbox row count=%d err=%v", count, err)
	}

	pub := &recordingPublisher{fail: 1}
	relay := outbox.NewRelay(store, pub, "relay-test")
	relay.TenantID = tid
	relay.RetryBase = time.Hour // keeps the row unavailable for the first assertion
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatal("first relay pass:", err)
	}
	if pub.count() != 0 {
		t.Fatal("failed publish must not be counted as delivered")
	}
	pending, _, _ := tenantStats(t, gdb, tid)
	if pending != 1 {
		t.Fatalf("tenant pending=%d", pending)
	}
	// Simulate the retry delay elapsing without sleeping in the test.
	if err := gdb.Exec("UPDATE outbox_events SET available_at = ? WHERE id = ?", time.Now().UTC().Add(-time.Second), event.ID).Error; err != nil {
		t.Fatal(err)
	}
	if outcomes, err := relay.ProcessOnce(ctx); err != nil || len(outcomes) != 1 || outcomes[0].State != "published" {
		t.Fatalf("second relay pass outcomes=%+v err=%v", outcomes, err)
	}
	if pub.count() != 1 {
		t.Fatal("event must be delivered exactly once after the retry")
	}
	_, published, dead := tenantStats(t, gdb, tid)
	if published != 1 || dead != 0 {
		t.Fatalf("tenant published=%d dead=%d", published, dead)
	}

	bad := mq.Event{ID: "f1_dead_" + tid, Type: mq.EventAuditLogged, TenantID: tid, Payload: json.RawMessage(`{}`)}
	if err := writer.Publish(ctx, "audit", bad); err != nil {
		t.Fatal(err)
	}
	deadRelay := outbox.NewRelay(store, &recordingPublisher{fail: 99}, "relay-dead")
	deadRelay.TenantID = tid
	deadRelay.MaxAttempts = 2
	for i := 0; i < 2; i++ {
		if _, err := deadRelay.ProcessOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if err := gdb.Exec("UPDATE outbox_events SET available_at = ? WHERE id = ?", time.Now().UTC().Add(-time.Second), bad.ID).Error; err != nil {
			t.Fatal(err)
		}
	}
	var letter outbox.DeadLetter
	if err := gdb.First(&letter, "id = ?", bad.ID).Error; err != nil {
		t.Fatal("exhausted event must be dead-lettered:", err)
	}
	if letter.Attempts != 2 || letter.LastError == "" {
		t.Fatalf("dead letter = %+v", letter)
	}
	var remaining int64
	if err := gdb.Model(&uow.Outbox{}).Where("id = ?", bad.ID).Count(&remaining).Error; err != nil || remaining != 0 {
		t.Fatalf("dead-lettered row still pending: %d %v", remaining, err)
	}
	t.Cleanup(func() { _ = gdb.Exec("DELETE FROM outbox_dead_letters WHERE tenant_id = ?", tid).Error })
}

func TestF1RelayLeaseIsExclusive(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	store := dbFrom(gdb)
	writer := outbox.NewWriter(store)
	for i := 0; i < 3; i++ {
		event := mq.Event{
			ID:   "f1_lease_" + tid + "_" + string(rune('a'+i)),
			Type: mq.EventAuditLogged, TenantID: tid, Payload: json.RawMessage(`{}`),
		}
		if err := writer.Publish(ctx, "audit", event); err != nil {
			t.Fatal(err)
		}
	}
	blocking := make(chan struct{})
	firstPub := &blockingPublisher{hold: blocking}
	first := outbox.NewRelay(store, firstPub, "first")
	first.TenantID = tid
	first.Batch = 3
	second := outbox.NewRelay(store, &recordingPublisher{}, "second")
	second.TenantID = tid
	go func() {
		_, _ = first.ProcessOnce(ctx)
	}()
	// Wait until the first relay has claimed rows by observing its leases.
	deadline := time.Now().Add(2 * time.Second)
	for {
		var leased int64
		_ = gdb.Model(&uow.Outbox{}).Where("tenant_id = ? AND lease_owner = ?", tid, "first").Count(&leased).Error
		if leased == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("first relay did not claim rows: %d", leased)
		}
		time.Sleep(5 * time.Millisecond)
	}
	outcomes, err := second.ProcessOnce(ctx)
	if err != nil || len(outcomes) != 0 {
		t.Fatalf("second relay must not claim leased rows: %+v %v", outcomes, err)
	}
	close(blocking)
}

type blockingPublisher struct{ hold chan struct{} }

func (p *blockingPublisher) Publish(ctx context.Context, _ string, _ mq.Event) error {
	select {
	case <-p.hold:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestF1OutboxRelayWithRealRabbitMQ(t *testing.T) {
	url := os.Getenv("RABBITMQ_URL")
	if url == "" {
		t.Skip("RABBITMQ_URL is required for real broker delivery")
	}
	gdb, ctx, tid, _ := dbtest.New(t)
	store := dbFrom(gdb)
	queue, err := mq.NewRabbitMQQueue(url)
	if err != nil {
		t.Fatal("connect rabbitmq:", err)
	}
	defer queue.Close()
	queue.SetRetryDelays(time.Millisecond)

	delivered := make(chan mq.Event, 1)
	if err := queue.Subscribe(ctx, "audit", "f1-"+tid, func(_ context.Context, event mq.Event) error {
		delivered <- event
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	writer := outbox.NewWriter(store)
	event := mq.Event{
		ID: "f1_rabbit_" + tid, Type: mq.EventAuditLogged, TenantID: tid,
		Payload: json.RawMessage(`{"action":"login"}`), OccurredAt: time.Now().UTC(),
	}
	if err := writer.Publish(ctx, "audit", event); err != nil {
		t.Fatal(err)
	}
	relay := outbox.NewRelay(store, queue, "real-rabbit")
	relay.TenantID = tid
	if _, err := relay.ProcessOnce(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-delivered:
		if got.ID != event.ID || got.TenantID != tid {
			t.Fatalf("delivered = %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("event was not confirmed and delivered by real broker")
	}
	pending, published, dead, err := relay.Stats(ctx)
	if err != nil || pending != 0 || published != 1 || dead != 0 {
		t.Fatalf("stats pending=%d published=%d dead=%d err=%v", pending, published, dead, err)
	}
}
