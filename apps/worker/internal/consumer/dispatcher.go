package consumer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

// Dispatcher 按事件类型分发到审计、通知与 Webhook 处理器。
type Dispatcher struct {
	Audit     AuditSink
	Mailer    mail.Mailer
	SMS       sms.Sender
	Webhooks  WebhookStore
	Deliverer *Deliverer
	// Deliveries is optional for unit tests. Production wiring always provides
	// it so every external target has an independent, durable delivery record.
	Deliveries *DeliveryStore
}

// Topics 是 worker 订阅的主题。
var Topics = []string{"audit", "notification", "webhook"}

// sideEffect returns the delivery status and error for one target. An empty
// status defaults to succeeded/failed from the error.
type sideEffect func(DeliveryTarget) (string, error)

// Handle 处理单条 MQ 事件。返回错误表示消费失败，由 MQ 重试；审计落库与收据
// 同事务，已成功的目标会在重投时跳过。
func (d *Dispatcher) Handle(ctx context.Context, event mq.Event) error {
	switch event.Type {
	case mq.EventAuditLogged:
		var audit notify.AuditEvent
		if err := json.Unmarshal(event.Payload, &audit); err != nil {
			return fmt.Errorf("consumer: decode audit event: %w", err)
		}
		if audit.TenantID == "" {
			audit.TenantID = event.TenantID
		}
		if audit.ID == "" {
			audit.ID = event.ID
		}
		if d.Audit != nil {
			if err := d.Audit.SaveAudit(ctx, audit, event); err != nil {
				if errors.Is(err, ErrReceiptConflict) {
					return nil // isolated conflict, acknowledged without side effects
				}
				return err
			}
		}
		return d.fanoutWebhooks(ctx, event)

	// domain.changed is the audit-topic fact committed by the UoW in the
	// business database. It carries the trusted actor, tenant, action and
	// affected targets; the worker turns it into a durable audit row.
	case "domain.changed":
		audit, err := auditFromDomainChange(event)
		if err != nil {
			return err
		}
		if d.Audit != nil {
			if err := d.Audit.SaveAudit(ctx, audit, event); err != nil {
				if errors.Is(err, ErrReceiptConflict) {
					return nil
				}
				return err
			}
		}
		return d.fanoutWebhooks(ctx, event)

	case mq.EventNotification:
		var note notify.Notification
		if err := json.Unmarshal(event.Payload, &note); err != nil {
			return fmt.Errorf("consumer: decode notification: %w", err)
		}
		if event.TenantID == "" {
			event.TenantID = note.TenantID
		}
		return d.sendNotification(ctx, event, note)

	case mq.EventWebhook:
		var delivery WebhookDelivery
		if err := json.Unmarshal(event.Payload, &delivery); err != nil {
			return fmt.Errorf("consumer: decode webhook delivery: %w", err)
		}
		if event.TenantID == "" {
			event.TenantID = delivery.Webhook.TenantID
		}
		if d.Deliverer == nil {
			return fmt.Errorf("consumer: webhook deliverer not configured")
		}
		if !delivery.Webhook.Wants(delivery.Event.Type) {
			return nil
		}
		if d.Deliveries == nil {
			return d.Deliverer.Deliver(ctx, delivery.Webhook, delivery.Event)
		}
		return d.deliver(ctx, event, []DeliveryTarget{webhookTarget(delivery.Webhook)}, func(target DeliveryTarget) (string, error) {
			return "", d.Deliverer.DeliverOnce(ctx, delivery.Webhook, delivery.Event)
		})

	default:
		return fmt.Errorf("consumer: unsupported event type %q", event.Type)
	}
}

type domainChangedPayload struct {
	Action           string   `json:"action"`
	ActorID          string   `json:"actor_id,omitempty"`
	IdentityTenantID string   `json:"identity_tenant_id"`
	OperationID      string   `json:"operation_id,omitempty"`
	Outcome          string   `json:"outcome"`
	Affected         []string `json:"affected"`
	Version          int64    `json:"version"`
}

// auditFromDomainChange maps the committed UoW fact to the audit event schema.
// Client-supplied identity never enters this path: actor and tenant come from
// the transaction context recorded by the producing service.
func auditFromDomainChange(event mq.Event) (notify.AuditEvent, error) {
	var change domainChangedPayload
	if err := json.Unmarshal(event.Payload, &change); err != nil {
		return notify.AuditEvent{}, fmt.Errorf("consumer: decode domain change: %w", err)
	}
	if change.Action == "" || event.TenantID == "" {
		return notify.AuditEvent{}, fmt.Errorf("consumer: domain change requires action and tenant")
	}
	details := map[string]any{
		"policy_version":     change.Version,
		"identity_tenant_id": change.IdentityTenantID,
	}
	if change.OperationID != "" {
		details["operation_id"] = change.OperationID
	}
	outcome := change.Outcome
	if outcome == "" {
		outcome = "committed"
	}
	return notify.AuditEvent{
		ID: event.ID, TenantID: event.TenantID, ActorID: change.ActorID,
		Action: change.Action, Resource: strings.Join(change.Affected, ","),
		Outcome: outcome, OccurredAt: event.OccurredAt, Details: details,
	}, nil
}

// fanoutWebhooks 按租户订阅把事件投递给 Webhook；未配置 WebhookStore 时跳过。
func (d *Dispatcher) fanoutWebhooks(ctx context.Context, event mq.Event) error {
	if d.Webhooks == nil || d.Deliverer == nil || event.TenantID == "" {
		return nil
	}
	subs, err := d.Webhooks.ActiveSubscriptions(ctx, event.TenantID)
	if err != nil {
		return err
	}
	if d.Deliveries == nil {
		var errs []string
		for _, sub := range subs {
			if err := d.Deliverer.Deliver(ctx, sub, event); err != nil {
				errs = append(errs, err.Error())
			}
		}
		if len(errs) > 0 {
			return fmt.Errorf("consumer: webhook fanout: %s", strings.Join(errs, "; "))
		}
		return nil
	}

	targets := make(map[string]DeliveryTarget, len(subs))
	ordered := make([]DeliveryTarget, 0, len(subs))
	for _, sub := range subs {
		if !sub.Wants(event.Type) {
			continue
		}
		target := webhookTarget(sub)
		targets[target.TargetKey] = target
		ordered = append(ordered, target)
	}
	return d.deliver(ctx, event, ordered, func(target DeliveryTarget) (string, error) {
		// The target label is the subscription ID; recover the subscription
		// with the same stable key used for the delivery record.
		for _, sub := range subs {
			if sub.ID == target.Target {
				return "", d.Deliverer.DeliverOnce(ctx, sub, event)
			}
		}
		return DeliveryFailed, fmt.Errorf("consumer: webhook subscription %s no longer active", target.Target)
	})
}

func webhookTarget(sub WebhookSubscription) DeliveryTarget {
	// The URL/secret is not copied into the delivery table. The target key
	// includes the URL so a reconfigured subscription is a distinct target,
	// while the operator-visible label stays the subscription ID.
	target := NewDeliveryTarget("webhook", sub.ID+"|"+sub.URL)
	target.Target = sub.ID
	return target
}

func notificationTarget(note notify.Notification) DeliveryTarget {
	sum := sha256.Sum256([]byte(note.Channel + "|" + note.To + "|" + note.Template))
	label := note.Channel + ":" + hex.EncodeToString(sum[:8])
	return NewDeliveryTarget(note.Channel, label)
}

// deliver plans durable target records, executes only due ones and records
// each result independently. A conflict is acknowledged without side effects.
func (d *Dispatcher) deliver(ctx context.Context, event mq.Event, targets []DeliveryTarget, send sideEffect) error {
	if d.Deliveries == nil {
		return errors.New("consumer: delivery store is not configured")
	}
	byKey := make(map[string]DeliveryTarget, len(targets))
	for _, target := range targets {
		byKey[target.TargetKey] = target
	}
	// One ID fallback for every consumer: hand-built events without an ID
	// still reach the same receipt as the claim module.
	eventID, err := ClaimID(event)
	if err != nil {
		return err
	}
	event.ID = eventID
	due, err := d.Deliveries.Plan(ctx, event, targets)
	if err != nil {
		if errors.Is(err, ErrReceiptConflict) {
			return nil
		}
		return err
	}
	if len(due) == 0 {
		pending, err := d.Deliveries.Pending(ctx, event.TenantID, event.ID)
		if err != nil {
			return err
		}
		if pending > 0 {
			return fmt.Errorf("consumer: %d delivery targets awaiting retry", pending)
		}
	}
	var errs []string
	for _, record := range due {
		target, ok := byKey[record.TargetKey]
		if !ok {
			return fmt.Errorf("consumer: delivery record %s has no active target", record.ID)
		}
		status, err := send(target)
		if status == "" {
			status = DeliverySucceeded
			if err != nil {
				status = DeliveryFailed
				var unknown *unknownDeliveryError
				if errors.As(err, &unknown) {
					status = DeliveryUnknown
				}
			}
		}
		if err != nil {
			errs = append(errs, err.Error())
		}
		if markErr := d.Deliveries.Mark(ctx, record, status, err); markErr != nil {
			return markErr
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("consumer: delivery failed: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (d *Dispatcher) sendNotification(ctx context.Context, event mq.Event, note notify.Notification) error {
	if note.TenantID == "" {
		return fmt.Errorf("consumer: notification tenant required")
	}
	if d.Deliveries == nil {
		return d.sendNotificationOnce(ctx, note)
	}
	return d.deliver(ctx, event, []DeliveryTarget{notificationTarget(note)}, func(DeliveryTarget) (string, error) {
		return "", d.sendNotificationOnce(ctx, note)
	})
}

func (d *Dispatcher) sendNotificationOnce(ctx context.Context, note notify.Notification) error {
	if note.Channel == "sms" {
		if d.SMS == nil {
			return fmt.Errorf("consumer: sms sender not configured")
		}
		msg, err := notify.ToSMSMessage(note)
		if err != nil {
			return err
		}
		if err := d.SMS.Send(ctx, msg); err != nil {
			// An external SMS gateway may have accepted the request before
			// the error; record the unknown result explicitly.
			return &unknownDeliveryError{err: err}
		}
		return nil
	}
	if d.Mailer == nil {
		return fmt.Errorf("consumer: mailer not configured")
	}
	if note.Channel != "" && note.Channel != "email" {
		return fmt.Errorf("consumer: unsupported notification channel %q", note.Channel)
	}
	body := note.Data["body"]
	if body == "" {
		body = fmt.Sprintf("notification: %s", note.Template)
	}
	if err := d.Mailer.Send(ctx, mail.Message{
		To: []string{note.To}, Subject: note.Template, Body: body,
	}); err != nil {
		return &unknownDeliveryError{err: err}
	}
	return nil
}

// unknownDeliveryError marks an external send whose result cannot be
// confirmed. It stays a failure for retry but is recorded as unknown.
type unknownDeliveryError struct{ err error }

func (e *unknownDeliveryError) Error() string { return "external result unknown: " + e.err.Error() }
func (e *unknownDeliveryError) Unwrap() error { return e.err }
