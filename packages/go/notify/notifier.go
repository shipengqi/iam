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
	Subject  string            `json:"subject,omitempty"` // 邮件主题；Template 仍是模板标识/短信码
	Template string            `json:"template"`
	Data     map[string]string `json:"data"`
}

// Notifier 统一通知入口：直接发送或通过 MQ 异步投递。
type Notifier struct {
	mailer     mail.Mailer
	smsSender  sms.Sender
	queue      mq.Queue
	mu         sync.Mutex
	sent       []Notification
	recordSent bool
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
	n.mu.Lock()
	n.smsSender = sender
	n.mu.Unlock()
}

// SetRecordSent 显式开启或关闭直发成功记录的保留，默认关闭以避免无界内存增长。
func (n *Notifier) SetRecordSent(enabled bool) {
	n.mu.Lock()
	n.recordSent = enabled
	if !enabled {
		n.sent = nil
	}
	n.mu.Unlock()
}

// Send 发送通知。队列可用时走异步（发布的事件由 worker 消费发送），否则同步发送。
func (n *Notifier) Send(ctx context.Context, note Notification) error {
	if note.TenantID == "" || note.To == "" || note.Template == "" {
		return fmt.Errorf("notify: tenant/to/template required")
	}
	if note.Channel != "sms" && note.Subject == "" {
		return fmt.Errorf("notify: subject required for email")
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

// sendDirect 是 Delivery seam 的直发 adapter：它只负责记录成功投递，所有
// channel / body / 结果分类判定都留在 Delivery 内。
func (n *Notifier) sendDirect(ctx context.Context, note Notification) error {
	n.mu.Lock()
	smsSender := n.smsSender
	n.mu.Unlock()
	if err := (Delivery{Mailer: n.mailer, SMS: smsSender}).Send(ctx, note); err != nil {
		return err
	}
	n.mu.Lock()
	if n.recordSent {
		n.sent = append(n.sent, note)
	}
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

// Sent 返回已发送通知（测试/审计用）。仅在通过 SetRecordSent(true) 显式开启后
// 记录内容，默认始终为空。
func (n *Notifier) Sent() []Notification {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Notification, len(n.sent))
	copy(out, n.sent)
	return out
}
