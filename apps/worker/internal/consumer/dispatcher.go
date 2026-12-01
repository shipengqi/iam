package consumer

import (
	"context"
	"encoding/json"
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
}

// Topics 是 worker 订阅的主题。
var Topics = []string{"audit", "notification", "webhook"}

// Handle 处理单条 MQ 事件。返回错误表示消费失败，由 MQ 重试（审计落库是幂等的）。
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
			if err := d.Audit.SaveAudit(ctx, audit); err != nil {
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
			if err := d.Audit.SaveAudit(ctx, audit); err != nil {
				return err
			}
		}
		return d.fanoutWebhooks(ctx, event)

	case mq.EventNotification:
		var note notify.Notification
		if err := json.Unmarshal(event.Payload, &note); err != nil {
			return fmt.Errorf("consumer: decode notification: %w", err)
		}
		return d.sendNotification(ctx, note)

	case mq.EventWebhook:
		var delivery WebhookDelivery
		if err := json.Unmarshal(event.Payload, &delivery); err != nil {
			return fmt.Errorf("consumer: decode webhook delivery: %w", err)
		}
		if d.Deliverer == nil {
			return fmt.Errorf("consumer: webhook deliverer not configured")
		}
		return d.Deliverer.Deliver(ctx, delivery.Webhook, delivery.Event)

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

func (d *Dispatcher) sendNotification(ctx context.Context, note notify.Notification) error {
	if note.TenantID == "" {
		return fmt.Errorf("consumer: notification tenant required")
	}
	if note.Channel == "sms" {
		if d.SMS == nil {
			return fmt.Errorf("consumer: sms sender not configured")
		}
		msg, err := notify.ToSMSMessage(note)
		if err != nil {
			return err
		}
		return d.SMS.Send(ctx, msg)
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
	return d.Mailer.Send(ctx, mail.Message{
		To: []string{note.To}, Subject: note.Template, Body: body,
	})
}
