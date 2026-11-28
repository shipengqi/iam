package mail_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/mail"
)

func TestNoopMailer(t *testing.T) {
	m := &mail.NoopMailer{}
	ctx := context.Background()
	msg := mail.Message{To: []string{"a@example.com"}, Subject: "Test", Body: "Hello"}
	if err := m.Send(ctx, msg); err != nil {
		t.Fatal(err)
	}
	if m.Count() != 1 {
		t.Fatalf("count = %d", m.Count())
	}
	if m.Messages[0].Subject != "Test" {
		t.Fatalf("message = %+v", m.Messages[0])
	}
}

func TestTemplateRendering(t *testing.T) {
	m, err := mail.NewSMTPMailer(mail.Config{
		Host: "localhost", Port: 1025, From: "noreply@example.com", FromName: "IAM",
		UseTLS: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = m.RegisterTemplate("verify", `<h1>验证码</h1><p>{{.Code}}</p>`)
	if err != nil {
		t.Fatal(err)
	}
	// 模板注册成功即可（实际发送需要 SMTP 服务器，此处不测）
}

func TestSMTPMailerUnregisteredTemplate(t *testing.T) {
	m, err := mail.NewSMTPMailer(mail.Config{Host: "localhost", Port: 1025, From: "noreply@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	err = m.Send(context.Background(), mail.Message{
		To: []string{"a@example.com"}, Subject: "Test", Template: "missing",
	})
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("expected template error, got %v", err)
	}
}
