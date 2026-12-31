// Package deliveryledger owns webhook contracts, durable receipts and delivery
// state, tenant-scoped operator reads, and retention of operational tables.
package deliveryledger

import (
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/mq"
)

// WebhookDelivery references a subscription; URL and signing secret are resolved
// by the worker and must never be copied into an outbox or MQ envelope.
type WebhookDelivery struct {
	WebhookID string   `json:"webhook_id"`
	Event     mq.Event `json:"event"`
}

// WebhookEventTypes returns the supported F2 event catalog. Notifications carry
// private recipient/body data and policy events are invalidation hints only.
// Returning a copy prevents callers from changing the shared catalog.
func WebhookEventTypes() []string {
	return []string{mq.EventAuditLogged, mq.EventDomainChanged, mq.EventWebhook}
}

// MatchEvent matches only catalog events, including for wildcard subscriptions.
func MatchEvent(events []string, eventType string) bool {
	supported := false
	for _, allowed := range WebhookEventTypes() {
		if allowed == eventType {
			supported = true
			break
		}
	}
	if !supported {
		return false
	}
	for _, want := range events {
		if want == "*" || want == eventType || (strings.HasSuffix(want, ".*") && strings.HasPrefix(eventType, strings.TrimSuffix(want, "*"))) {
			return true
		}
	}
	return false
}

// SupportsSubscription rejects patterns that cannot match any catalog event.
func SupportsSubscription(pattern string) bool {
	for _, eventType := range WebhookEventTypes() {
		if MatchEvent([]string{pattern}, eventType) {
			return true
		}
	}
	return false
}
