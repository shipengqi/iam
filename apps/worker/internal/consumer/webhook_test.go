package consumer_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// 这些用例投递到本地 httptest 服务器（环回地址），而生产默认客户端会拒绝
// 非公网目标，所以显式注入 srv.Client()。出网目标校验本身由 webhook_egress_test.go
// 覆盖，不在这里重复。
func TestWebhookDeliverySignature(t *testing.T) {
	var received mq.Event
	var sig, timestamp, eventType, tenant, delivery, eventID string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &received)
		sig = r.Header.Get("X-IAM-Signature")
		timestamp = r.Header.Get("X-IAM-Timestamp")
		eventType = r.Header.Get("X-IAM-Event")
		tenant = r.Header.Get("X-IAM-Tenant")
		delivery = r.Header.Get("X-IAM-Delivery")
		eventID = r.Header.Get("X-IAM-Event-ID")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	sub := consumer.WebhookSubscription{ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "secret", Events: []string{"*"}}
	event := mq.Event{ID: "evt_1", Type: "audit.logged", TenantID: "t_1", Payload: json.RawMessage(`{"x":1}`)}
	if err := consumer.NewDeliverer(srv.Client(), 1, 0).Deliver(context.Background(), sub, event); err != nil {
		t.Fatal(err)
	}
	if received.ID != "evt_1" || eventType != "audit.logged" || tenant != "t_1" ||
		delivery != "wh_1:evt_1" || eventID != "evt_1" {
		t.Fatalf("unexpected delivery: %+v headers=%s/%s/%s/%s/%s", received, eventType, tenant, delivery, eventID, timestamp)
	}
	body, _ := json.Marshal(event)
	want := "sha256=" + consumer.SignWebhook(sub.Secret, timestamp, body)
	if sig != want {
		t.Fatalf("signature = %s, want %s", sig, want)
	}
}

func TestWebhookRetryOnFailure(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sub := consumer.WebhookSubscription{ID: "wh_1", TenantID: "t_1", URL: srv.URL, Secret: "s", Events: []string{"*"}}
	err := consumer.NewDeliverer(srv.Client(), 3, 0).Deliver(context.Background(), sub, mq.Event{Type: "audit.logged"})
	if err != nil || calls.Load() != 3 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}

func TestWebhookRetryExhausted(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()

	sub := consumer.WebhookSubscription{ID: "wh_1", URL: srv.URL, Secret: "s", Events: []string{"*"}}
	err := consumer.NewDeliverer(srv.Client(), 2, 0).Deliver(context.Background(), sub, mq.Event{Type: "audit.logged"})
	if err == nil || calls.Load() != 2 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}

func TestWebhookEventFilter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer srv.Close()

	sub := consumer.WebhookSubscription{ID: "wh_1", URL: srv.URL, Secret: "s", Events: []string{"domain.*"}}
	deliverer := consumer.NewDeliverer(srv.Client(), 1, 0)
	ctx := context.Background()
	if err := deliverer.Deliver(ctx, sub, mq.Event{Type: "audit.logged"}); err != nil || calls.Load() != 0 {
		t.Fatalf("filtered event should not be delivered: %v %d", err, calls.Load())
	}
	if err := deliverer.Deliver(ctx, sub, mq.Event{Type: "domain.changed"}); err != nil || calls.Load() != 1 {
		t.Fatalf("prefix match failed: %v %d", err, calls.Load())
	}
}

func TestWebhookCancelStopsRetry(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	sub := consumer.WebhookSubscription{ID: "wh_1", URL: srv.URL, Secret: "s", Events: []string{"*"}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	err := consumer.NewDeliverer(srv.Client(), 3, time.Second).Deliver(ctx, sub, mq.Event{Type: "audit.logged"})
	if err == nil {
		t.Fatal("cancelled retry should return error")
	}
}
