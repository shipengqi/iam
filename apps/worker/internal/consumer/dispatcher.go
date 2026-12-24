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

// DeliverySink 是持久化投递台账的窄接口。生产装配使用 *DeliveryStore，
// 单测可以用内存 fake 验证回执身份与计划顺序。
type DeliverySink interface {
	Plan(ctx context.Context, event mq.Event, targets []DeliveryTarget) ([]DeliveryRecord, error)
	Mark(ctx context.Context, record DeliveryRecord, status string, deliveryErr error) error
	Pending(ctx context.Context, tenantID, eventID string) (int64, error)
}

// Dispatcher 按事件类型分发到审计、通知与 Webhook 处理器。
type Dispatcher struct {
	Audit     AuditSink
	Mailer    mail.Mailer
	SMS       sms.Sender
	Webhooks  WebhookStore
	Deliverer *Deliverer
	// Deliveries is optional for unit tests. Production wiring always provides
	// it so every external target has an independent, durable delivery record.
	Deliveries DeliverySink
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
	case mq.EventDomainChanged:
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
		if d.Deliverer == nil {
			return fmt.Errorf("consumer: webhook deliverer not configured")
		}
		// 载荷只携带订阅 ID：签名密钥在投递时从 webhooks 表解密。
		// 引用已失效的订阅没有目标可投递，ack 而不是无限重试。
		sub, err := d.webhookSubscription(ctx, event.TenantID, delivery.WebhookID)
		if err != nil {
			if errors.Is(err, ErrWebhookSubscriptionGone) {
				if d.Deliveries == nil {
					return nil
				}
				// Settle any delivery records left pending by the previous
				// configuration as cancelled. With no current target every
				// open record for this event is an orphan.
				return d.deliver(ctx, event, nil, func(DeliveryTarget) (string, error) {
					return "", nil
				})
			}
			return err
		}
		if !sub.Wants(delivery.Event.Type) {
			return nil
		}
		if d.Deliveries == nil {
			return d.Deliverer.Deliver(ctx, sub, delivery.Event)
		}
		return d.deliver(ctx, event, []DeliveryTarget{webhookTarget(sub)}, func(target DeliveryTarget) (string, error) {
			return "", d.Deliverer.DeliverOnce(ctx, sub, delivery.Event)
		})

	default:
		return fmt.Errorf("consumer: unsupported event type %q", event.Type)
	}
}

// auditFromDomainChange maps the committed UoW fact to the audit event schema.
// Client-supplied identity never enters this path: actor and tenant come from
// the transaction context recorded by the producing service.
func auditFromDomainChange(event mq.Event) (notify.AuditEvent, error) {
	change, err := mq.DecodeDomainChange(event.Payload, event.TenantID)
	if err != nil {
		return notify.AuditEvent{}, fmt.Errorf("consumer: domain change: %w", err)
	}
	details := map[string]any{
		"policy_version":     change.Version,
		"identity_tenant_id": change.IdentityTenantID,
	}
	if change.OperationID != "" {
		details["operation_id"] = change.OperationID
	}
	return notify.AuditEvent{
		ID: event.ID, TenantID: event.TenantID, ActorID: change.ActorID,
		Action: change.Action, Resource: strings.Join(change.Affected, ","),
		Outcome: change.Outcome, OccurredAt: event.OccurredAt, Details: details,
	}, nil
}

// webhookSubscription 解析显式投递引用的订阅。租户来自已提交事件的信封，
// 不接受载荷自报的身份；密钥在这里解密，因此它从不进入 outbox 与 MQ。
func (d *Dispatcher) webhookSubscription(ctx context.Context, tenantID, id string) (WebhookSubscription, error) {
	if d.Webhooks == nil {
		return WebhookSubscription{}, fmt.Errorf("consumer: webhook store not configured")
	}
	if tenantID == "" {
		return WebhookSubscription{}, fmt.Errorf("consumer: webhook tenant required")
	}
	if id == "" {
		return WebhookSubscription{}, fmt.Errorf("consumer: webhook id required")
	}
	return d.Webhooks.Subscription(ctx, tenantID, id)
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
	// still reach the same receipt as the claim module. Keep the envelope
	// untouched for Plan: writing the derived ID back would change its
	// fingerprint and turn the shared audit receipt into a conflict.
	eventID, err := ClaimID(event)
	if err != nil {
		return err
	}
	due, err := d.Deliveries.Plan(ctx, event, targets)
	if err != nil {
		if errors.Is(err, ErrReceiptConflict) {
			return nil
		}
		return err
	}
	var errs []string
	for _, record := range due {
		target, ok := byKey[record.TargetKey]
		if !ok {
			// The subscription or target disappeared while this record was
			// pending. Mark it terminal and keep delivering sibling targets
			// instead of failing the whole event forever.
			orphanErr := fmt.Errorf("consumer: delivery target for record %s is no longer active", record.ID)
			if markErr := d.Deliveries.Mark(ctx, record, DeliveryCancelled, orphanErr); markErr != nil {
				return markErr
			}
			continue
		}
		status, err := send(target)
		if status == "" {
			status = DeliverySucceeded
			if err != nil {
				status = DeliveryFailed
				if errors.Is(err, notify.ErrDeliveryUnknown) {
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
	// 始终在写完本轮结果后统一复核剩余未终结目标：
	//  - 仍有待重试兄弟目标（含尚未到 next_attempt_at 的目标）→ 绝不提前 ACK；
	//  - 全部目标已达终态（含超过 MaxAttempts 转为 abandoned）→ 返回 nil 干净 ACK。
	pending, err := d.Deliveries.Pending(ctx, event.TenantID, eventID)
	if err != nil {
		return err
	}
	if pending > 0 {
		if len(errs) > 0 {
			return fmt.Errorf("consumer: delivery failed (%d pending): %s", pending, strings.Join(errs, "; "))
		}
		return fmt.Errorf("consumer: %d delivery targets awaiting retry", pending)
	}
	return nil
}

func (d *Dispatcher) sendNotification(ctx context.Context, event mq.Event, note notify.Notification) error {
	if note.TenantID == "" {
		return fmt.Errorf("consumer: notification tenant required")
	}
	// Queue consumption is the second adapter of the notify.Delivery seam.
	// Channel resolution, body fallback and unknown-result marking already
	// happened inside that module; this adapter only maps the error to a
	// durable receipt status.
	send := func(ctx context.Context) error {
		return (notify.Delivery{Mailer: d.Mailer, SMS: d.SMS}).Send(ctx, note)
	}
	if d.Deliveries == nil {
		return send(ctx)
	}
	return d.deliver(ctx, event, []DeliveryTarget{notificationTarget(note)}, func(DeliveryTarget) (string, error) {
		return "", send(ctx)
	})
}
