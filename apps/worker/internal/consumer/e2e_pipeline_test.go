package consumer_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/domainverify"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

type e2eDeliveryTracker struct {
	mu      sync.Mutex
	records map[string]string
}

func newE2EDeliveryTracker() *e2eDeliveryTracker {
	return &e2eDeliveryTracker{records: map[string]string{}}
}

func (t *e2eDeliveryTracker) Plan(_ context.Context, event mq.Event, targets []deliveryledger.DeliveryTarget) ([]deliveryledger.DeliveryRecord, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	due := make([]deliveryledger.DeliveryRecord, 0, len(targets))
	for _, target := range targets {
		key := event.ID + "|" + target.Kind + "|" + target.TargetKey
		status, ok := t.records[key]
		if !ok {
			status = deliveryledger.DeliveryPending
			t.records[key] = status
		}
		if status == deliveryledger.DeliverySucceeded {
			continue // 已成功目标跳过，保证重投幂等
		}
		due = append(due, deliveryledger.DeliveryRecord{
			ID: key, TenantID: event.TenantID, EventID: event.ID,
			Kind: target.Kind, TargetKey: target.TargetKey, Target: target.Target,
			Status: status,
		})
	}
	return due, nil
}

func (t *e2eDeliveryTracker) Mark(_ context.Context, rec deliveryledger.DeliveryRecord, status string, _ error) error {
	t.mu.Lock()
	t.records[rec.ID] = status
	t.mu.Unlock()
	return nil
}

func (t *e2eDeliveryTracker) Pending(_ context.Context, _, _ string) (int64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var n int64
	for _, status := range t.records {
		if status == deliveryledger.DeliveryPending || status == deliveryledger.DeliveryFailed {
			n++
		}
	}
	return n, nil
}

// TestE2EWorkerMQAuditWebhookSSRFAndIdempotency 端到端串联 worker 异步消费主链路：
//  1. 生产默认 Deliverer（内置 platform/netguard）对内网回环 Webhook fail-closed 且零触达；
//  2. MemoryQueue 发布 domain.changed 事件 -> Dispatcher 落盘审计并扇出 HMAC-SHA256 签名 Webhook；
//  3. 重投同一事件按投递台账跳过已成功目标，保证幂等不重发。
func TestE2EWorkerMQAuditWebhookSSRFAndIdempotency(t *testing.T) {
	var delivered atomic.Int32
	var gotSig, gotTS, gotEvent, gotBody string
	var mu sync.Mutex

	publicReceiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotSig = r.Header.Get("X-IAM-Signature")
		gotTS = r.Header.Get("X-IAM-Timestamp")
		gotEvent = r.Header.Get("X-IAM-Event")
		gotBody = string(body)
		mu.Unlock()
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer publicReceiver.Close()

	var ssrfHits atomic.Int32
	internalTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ssrfHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer internalTarget.Close()

	webhookSecret := "whsec_e2e_signing_key"

	// 1. 生产默认 Deliverer（nil client -> netguard.NewHTTPClient）拦截内网回环地址
	safeDeliverer := consumer.NewDeliverer(nil, 1, 0)
	if err := safeDeliverer.Deliver(context.Background(), consumer.WebhookSubscription{
		ID: "wh-ssrf", TenantID: "t_e2e", URL: internalTarget.URL + "/steal",
		Secret: webhookSecret, Events: []string{mq.EventDomainChanged},
	}, mq.Event{ID: "evt-ssrf", TenantID: "t_e2e", Type: mq.EventDomainChanged, Payload: json.RawMessage(`{}`)}); err == nil {
		t.Fatal("default Deliverer with netguard must block loopback webhook target")
	}
	if ssrfHits.Load() != 0 {
		t.Fatalf("internal SSRF target was hit %d times, want 0", ssrfHits.Load())
	}

	// 2. 经真实 mq.MemoryQueue 发布 domain.changed 事件 -> Dispatcher 消费 -> 审计 + HMAC Webhook 投递
	auditSink := &fakeAuditSink{}
	tracker := newE2EDeliveryTracker()
	dispatcher := &consumer.Dispatcher{
		Audit: auditSink,
		Webhooks: &fakeWebhookStore{subs: []consumer.WebhookSubscription{{
			ID: "wh-ok", TenantID: "t_e2e", URL: publicReceiver.URL + "/hook",
			Secret: webhookSecret, Events: []string{mq.EventDomainChanged},
		}}},
		Deliverer:  consumer.NewDeliverer(publicReceiver.Client(), 1, 0),
		Deliveries: tracker,
	}

	queue := mq.NewMemoryQueue(16)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{}, 2)
	if err := queue.Subscribe(ctx, "audit", "worker-e2e", func(hctx context.Context, ev mq.Event) error {
		err := dispatcher.Handle(hctx, ev)
		done <- struct{}{}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	payload, _ := json.Marshal(map[string]any{
		"action":  "user.status_updated",
		"actor":   "admin-1",
		"targets": []string{"u-42"},
	})
	ev := mq.Event{
		ID: "evt-e2e-1", TenantID: "t_e2e", Type: mq.EventDomainChanged,
		Payload: payload,
	}
	if err := queue.Publish(ctx, "audit", ev); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not consume audit event in time")
	}

	if auditSink.Count() != 1 {
		t.Fatalf("audit count = %d, want 1", auditSink.Count())
	}
	if delivered.Load() != 1 {
		t.Fatalf("webhook deliveries = %d, want 1", delivered.Load())
	}
	mu.Lock()
	sig, ts, evHdr, body := gotSig, gotTS, gotEvent, gotBody
	mu.Unlock()
	if evHdr != mq.EventDomainChanged || sig == "" || ts == "" || body == "" {
		t.Fatalf("unexpected webhook headers/body: event=%q ts=%q sig=%q body=%q", evHdr, ts, sig, body)
	}
	wantSig := "sha256=" + consumer.SignWebhook(webhookSecret, ts, []byte(body))
	if sig != wantSig {
		t.Fatalf("webhook HMAC signature = %q, want %q", sig, wantSig)
	}

	// 3. 重投同一事件：已成功投递的 webhook 目标必须被台账跳过（幂等不重发）
	if err := queue.Publish(ctx, "audit", ev); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not process redelivered event in time")
	}
	if delivered.Load() != 1 {
		t.Fatalf("redelivered event re-sent webhook: deliveries = %d, want 1", delivered.Load())
	}
}

type e2eSweepStore struct {
	mu       sync.Mutex
	rows     []domain.AppVerifiedDomain
	advanced bool
	renewed  map[string]bool
}

func (s *e2eSweepStore) Due(_ context.Context, now time.Time, limit int) ([]domain.AppVerifiedDomain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.AppVerifiedDomain
	for _, r := range s.rows {
		if r.ExpiresAt != nil && !r.ExpiresAt.After(now) {
			out = append(out, r)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}
func (s *e2eSweepStore) Advance(_ context.Context, _ time.Time) error {
	s.mu.Lock()
	s.advanced = true
	s.mu.Unlock()
	return nil
}
func (s *e2eSweepStore) MarkVerified(ctx context.Context, row domain.AppVerifiedDomain, _, _ time.Time) error {
	tid, _ := domain.TenantIDFromContext(ctx)
	s.mu.Lock()
	s.renewed[tid+":"+row.Domain] = true
	s.mu.Unlock()
	return nil
}

type e2eDomainFetcher struct {
	docs map[string]domainverify.Document
}

func (f e2eDomainFetcher) Fetch(_ context.Context, host string) (domainverify.Document, error) {
	doc, ok := f.docs[host]
	if !ok {
		return domainverify.Document{}, domainverify.ErrInvalidDoc
	}
	return doc, nil
}

// TestE2EWorkerCrossTenantDomainSweeper 验证 worker 定时任务在无租户背景上下文中
// 跨租户推进域名状态并按每行 TenantID 独立续期。
func TestE2EWorkerCrossTenantDomainSweeper(t *testing.T) {
	past := time.Now().UTC().Add(-2 * time.Hour)
	store := &e2eSweepStore{
		rows: []domain.AppVerifiedDomain{
			{TenantID: "t_alpha", AppID: "app1", Domain: "alpha.example.com", Challenge: "ch1", Status: "verified", ExpiresAt: &past},
			{TenantID: "t_beta", AppID: "app2", Domain: "beta.example.com", Challenge: "ch2", Status: "expired", ExpiresAt: &past},
		},
		renewed: map[string]bool{},
	}
	fetcher := e2eDomainFetcher{docs: map[string]domainverify.Document{
		"alpha.example.com": {Resource: "https://alpha.example.com", IAMChallenge: "ch1"},
	}}
	sweeper, err := domainverify.NewSweeper(store, fetcher, time.Hour, 50)
	if err != nil {
		t.Fatal(err)
	}
	count, err := sweeper.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("sweeper RunOnce: %v", err)
	}
	if !store.advanced || count != 1 || !store.renewed["t_alpha:alpha.example.com"] || store.renewed["t_beta:beta.example.com"] {
		t.Fatalf("unexpected sweep state: advanced=%v count=%d renewed=%v", store.advanced, count, store.renewed)
	}
}
