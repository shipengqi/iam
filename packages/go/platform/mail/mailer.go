// Package mail 提供邮件发送抽象，基于 wneessen/go-mail（MIT）。
package mail

import (
	"context"
	"sync"
	"time"

	mail "github.com/wneessen/go-mail"
)

// Message 邮件消息。正文与主题由 mail.Renderer 在投递前生成，
// SMTP adapter 只负责把已渲染的消息送出去。
type Message struct {
	To      []string
	Subject string
	Body    string
}

// Mailer 邮件发送接口，便于测试与异步投递。
type Mailer interface {
	Send(ctx context.Context, msg Message) error
}

// Config SMTP 配置。
type Config struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	FromName string
	UseTLS   bool
}

// SMTPMailer 用 go-mail 实现。
type SMTPMailer struct {
	cfg    Config
	client *mail.Client
}

func NewSMTPMailer(cfg Config) (*SMTPMailer, error) {
	opts := []mail.Option{
		mail.WithPort(cfg.Port),
		mail.WithTimeout(10 * time.Second),
	}
	// 仅在配置了认证凭据时启用 SMTP AUTH，兼容企业内网免认证 SMTP 中继与 Mailpit。
	if cfg.Username != "" || cfg.Password != "" {
		opts = append(opts,
			mail.WithSMTPAuth(mail.SMTPAuthPlain),
			mail.WithUsername(cfg.Username),
			mail.WithPassword(cfg.Password),
		)
	}
	if cfg.UseTLS {
		opts = append(opts, mail.WithTLSPortPolicy(mail.TLSMandatory))
	} else {
		opts = append(opts, mail.WithTLSPortPolicy(mail.NoTLS))
	}
	client, err := mail.NewClient(cfg.Host, opts...)
	if err != nil {
		return nil, err
	}
	return &SMTPMailer{cfg: cfg, client: client}, nil
}

func (m *SMTPMailer) Send(ctx context.Context, msg Message) error {
	message := mail.NewMsg()
	if err := message.FromFormat(m.cfg.FromName, m.cfg.From); err != nil {
		return err
	}
	if err := message.To(msg.To...); err != nil {
		return err
	}
	message.Subject(msg.Subject)
	message.SetBodyString(mail.TypeTextHTML, msg.Body)
	return m.client.DialAndSendWithContext(ctx, message)
}

// DiscardMailer 不发送也不保留任何邮件，用于生产/开发环境的无 SMTP 回退。
type DiscardMailer struct{}

func (DiscardMailer) Send(context.Context, Message) error { return nil }

// NoopMailer 不发送邮件，记录调用以便测试断言；仅用于测试，生产回退请用
// DiscardMailer，避免邮件正文与验证码等敏感内容常驻内存。
type NoopMailer struct {
	mu       sync.Mutex
	Messages []Message
}

func (n *NoopMailer) Send(ctx context.Context, msg Message) error {
	n.mu.Lock()
	n.Messages = append(n.Messages, msg)
	n.mu.Unlock()
	return nil
}

func (n *NoopMailer) Count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.Messages)
}

var (
	_ Mailer = (*SMTPMailer)(nil)
	_ Mailer = DiscardMailer{}
	_ Mailer = (*NoopMailer)(nil)
)
