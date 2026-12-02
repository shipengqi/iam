package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

// Notification 通知请求。ID 是持有者分配的持久事实身份；重试同一个通知
// 必须复用原 ID，否则消费者会把一次事实当成两次（ADR-0011）。
type Notification struct {
	ID       string            `json:"id"`
	TenantID string            `json:"tenant_id"`
	Channel  string            `json:"channel"` // email / sms
	To       string            `json:"to"`
	Template string            `json:"template"`
	Data     map[string]string `json:"data"`
}

// Notifier 统一通知入口：直接发送或通过 MQ 异步投递。
type Notifier struct {
	mailer    mail.Mailer
	smsSender sms.Sender
	queue     mq.Queue
	mu        sync.Mutex
	sent      []Notification
}

func NewNotifier(mailer mail.Mailer, queue mq.Queue) *Notifier {
	return &Notifier{mailer: mailer, queue: queue}
}

// NewNotifierWithSMS 构造同时支持邮件与短信的通知器。
func NewNotifierWithSMS(mailer mail.Mailer, smsSender sms.Sender, queue mq.Queue) *Notifier {
	return &Notifier{mailer: mailer, smsSender: smsSender, queue: queue}
}

// SetSMSSender 注入短信发送器；未注入时 sms 通道直接发送会返回错误。
func (n *Notifier) SetSMSSender(sender sms.Sender) {
	n.smsSender = sender
}

// Send 发送通知。队列可用时走异步（发布的事件由 worker 消费发送），否则同步发送。
func (n *Notifier) Send(ctx context.Context, note Notification) error {
	if note.TenantID == "" || note.To == "" || note.Template == "" {
		return fmt.Errorf("notify: tenant/to/template required")
	}
	if n.queue != nil {
		if note.ID == "" {
			return fmt.Errorf("notify: notification ID required for durable publish")
		}
		payload, err := json.Marshal(note)
		if err != nil {
			return err
		}
		// Durable producer: ADR-0011 is at-least-once, so the caller's stable
		// ID is carried verbatim. The envelope never invents a new one.
		envelope, err := mq.NewEvent(mq.EventSpec{
			ID: note.ID, Type: mq.EventNotification, TenantID: note.TenantID,
			Payload: payload, Durable: true,
		})
		if err != nil {
			return err
		}
		return n.queue.Publish(ctx, "notification", envelope)
	}
	return n.sendDirect(ctx, note)
}

// sendDirect 同步发送（邮件 / 短信通道）。
func (n *Notifier) sendDirect(ctx context.Context, note Notification) error {
	switch note.Channel {
	case "email", "":
		if n.mailer != nil {
			body := note.Data["body"]
			if body == "" {
				body = fmt.Sprintf("notification: %s", note.Template)
			}
			if err := n.mailer.Send(ctx, mail.Message{
				To: []string{note.To}, Subject: note.Template, Body: body,
			}); err != nil {
				return err
			}
		}
	case "sms":
		if n.smsSender == nil {
			return fmt.Errorf("notify: sms sender not configured")
		}
		msg, err := ToSMSMessage(note)
		if err != nil {
			return err
		}
		if err := n.smsSender.Send(ctx, msg); err != nil {
			return err
		}
	default:
		return fmt.Errorf("notify: unsupported channel %q", note.Channel)
	}
	n.mu.Lock()
	n.sent = append(n.sent, note)
	n.mu.Unlock()
	return nil
}

// ToSMSMessage 把统一通知映射为短信请求：
//   - To 为手机号；Template 为短信模板 Code；
//   - Data["sign_name"] 为签名（留空用 Provider 默认签名）；
//   - Data["params"] 为模板变量 JSON 字符串，如 {"code":"123456"}。
func ToSMSMessage(note Notification) (sms.Message, error) {
	msg := sms.Message{
		Phone: note.To, TemplateCode: note.Template, SignName: note.Data["sign_name"],
		Params: map[string]string{},
	}
	if raw := note.Data["params"]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &msg.Params); err != nil {
			return sms.Message{}, fmt.Errorf("notify: decode sms params: %w", err)
		}
	}
	return msg, nil
}

// Sent 返回已发送通知（测试/审计用）。
func (n *Notifier) Sent() []Notification {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Notification, len(n.sent))
	copy(out, n.sent)
	return out
}
