// Package mail 提供邮件发送抽象，基于 wneessen/go-mail（MIT）。
package mail

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"sync"
	"time"

	mail "github.com/wneessen/go-mail"
)

// Message 邮件消息。
type Message struct {
	To      []string
	Subject string
	Body    string
	// Template 可选：模板名 + 数据，渲染后覆盖 Body
	Template string
	Data     any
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
	tmplMu sync.RWMutex
	tmpls  map[string]*template.Template
}

func NewSMTPMailer(cfg Config) (*SMTPMailer, error) {
	opts := []mail.Option{
		mail.WithPort(cfg.Port),
		mail.WithSMTPAuth(mail.SMTPAuthPlain),
		mail.WithUsername(cfg.Username),
		mail.WithPassword(cfg.Password),
		mail.WithTimeout(10 * time.Second),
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
	return &SMTPMailer{cfg: cfg, client: client, tmpls: map[string]*template.Template{}}, nil
}

func (m *SMTPMailer) Send(ctx context.Context, msg Message) error {
	body := msg.Body
	if msg.Template != "" {
		m.tmplMu.RLock()
		tmpl := m.tmpls[msg.Template]
		m.tmplMu.RUnlock()
		if tmpl == nil {
			return fmt.Errorf("mail: template %q not registered", msg.Template)
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, msg.Data); err != nil {
			return err
		}
		body = buf.String()
	}

	message := mail.NewMsg()
	if err := message.FromFormat(m.cfg.FromName, m.cfg.From); err != nil {
		return err
	}
	if err := message.To(msg.To...); err != nil {
		return err
	}
	message.Subject(msg.Subject)
	message.SetBodyString(mail.TypeTextHTML, body)
	return m.client.DialAndSendWithContext(ctx, message)
}

// RegisterTemplate 注册 HTML 邮件模板。
func (m *SMTPMailer) RegisterTemplate(name, text string) error {
	tmpl, err := template.New(name).Parse(text)
	if err != nil {
		return err
	}
	m.tmplMu.Lock()
	m.tmpls[name] = tmpl
	m.tmplMu.Unlock()
	return nil
}

// NoopMailer 不发送邮件，仅供测试/开发环境。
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
	_ Mailer = (*NoopMailer)(nil)
)
