package mq_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// TestF1PublishPolicyHint publishes one durable policy hint to a running
// RabbitMQ broker so the per-instance auth subscribers can be observed.
func TestF1PublishPolicyHint(t *testing.T) {
	tenant := os.Getenv("F1_POLICY_TENANT")
	if tenant == "" {
		t.Skip("F1_POLICY_TENANT is required for the production hint probe")
	}
	url := os.Getenv("RABBITMQ_URL")
	if url == "" {
		t.Fatal("RABBITMQ_URL is required")
	}
	queue, err := mq.NewRabbitMQQueue(url)
	if err != nil {
		t.Fatal(err)
	}
	defer queue.Close()
	payload := []byte(fmt.Sprintf(`{"tenant_id":%q,"version":%d,"affected":["f1-probe"],"reload":true}`, tenant, time.Now().Unix()))
	event := mq.Event{
		ID: "f1_hint_" + fmt.Sprint(time.Now().UnixNano()), Type: mq.EventPolicyChanged,
		TenantID: tenant, Payload: payload, OccurredAt: time.Now().UTC(),
	}
	if err := queue.Publish(context.Background(), "policy", event); err != nil {
		t.Fatal("confirmed policy publish failed:", err)
	}
	t.Log("published policy hint", event.ID, "tenant", tenant)
}
