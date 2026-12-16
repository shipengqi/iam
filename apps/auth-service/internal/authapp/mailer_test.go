package authapp

import (
	"strings"
	"testing"
)

// SMTP 已配置但客户端参数非法时必须让 Build 失败，不能静默退回 DiscardMailer（INFRA-13）。
func TestNewMailerFailsWhenSMTPMailerInvalid(t *testing.T) {
	_, err := newMailer(Config{SMTPHost: "smtp.example.com", SMTPPort: 0, SMTPFrom: "no-reply@example.com"})
	if err == nil {
		t.Fatal("expected invalid SMTP configuration to fail")
	}
	if !strings.Contains(err.Error(), "configure mailer") {
		t.Fatalf("error = %v, want configure mailer context", err)
	}
}

func TestNewMailerDiscardsWhenSMTPHostEmpty(t *testing.T) {
	m, err := newMailer(Config{})
	if err != nil {
		t.Fatalf("newMailer without SMTP_HOST: %v", err)
	}
	if m == nil {
		t.Fatal("newMailer returned nil mailer")
	}
}
