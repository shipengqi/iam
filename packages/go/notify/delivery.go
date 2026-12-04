package notify

import (
	"context"
	"errors"
	"fmt"

	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

// ErrDeliveryUnknown 标记外部 Provider 已收到请求但结果无法确认的发送失败。
// 调用方仍按失败重试；需要独立收据的消费者用 errors.Is 把它映射为 unknown 状态。
var ErrDeliveryUnknown = errors.New("notify: external delivery result unknown")

// Delivery 是通知投递的单一 module：它拥有 channel→adapter 判定、空 channel
// 默认值、body fallback、短信参数映射与外部结果分类。
//
// seam 很小：调用方只提供两个 adapter 与一条 Notification。直发（Notifier）与
// 队列消费（worker）都是这个 seam 的 adapter，不再各自重复上述判定。
type Delivery struct {
	Mailer mail.Mailer
	SMS    sms.Sender
}

// Send 执行一次外部投递。除了外部 Provider 的发送失败，错误都是本地校验失败，
// 不会被标记为结果未知。
func (d Delivery) Send(ctx context.Context, note Notification) error {
	switch note.Channel {
	case "", "email":
		if d.Mailer == nil {
			return fmt.Errorf("notify: mailer not configured")
		}
		if note.Subject == "" {
			return fmt.Errorf("notify: subject required for email")
		}
		body := note.Data["body"]
		if body == "" {
			body = fmt.Sprintf("notification: %s", note.Template)
		}
		if err := d.Mailer.Send(ctx, mail.Message{
			To: []string{note.To}, Subject: note.Subject, Body: body,
		}); err != nil {
			return unknownDelivery(err)
		}
	case "sms":
		if d.SMS == nil {
			return fmt.Errorf("notify: sms sender not configured")
		}
		msg, err := ToSMSMessage(note)
		if err != nil {
			return err
		}
		if err := d.SMS.Send(ctx, msg); err != nil {
			return unknownDelivery(err)
		}
	default:
		return fmt.Errorf("notify: unsupported channel %q", note.Channel)
	}
	return nil
}

func unknownDelivery(err error) error {
	return fmt.Errorf("%w: %w", ErrDeliveryUnknown, err)
}
