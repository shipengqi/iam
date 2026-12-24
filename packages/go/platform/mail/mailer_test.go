package mail_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/mail"
)

func TestDiscardMailer(t *testing.T) {
	var m mail.Mailer = mail.DiscardMailer{}
	if err := m.Send(context.Background(), mail.Message{To: []string{"a@example.com"}, Subject: "Test", Body: "secret-otp"}); err != nil {
		t.Fatal(err)
	}
}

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
	if m.Messages[0].Subject != "Test" || m.Messages[0].Body != "Hello" {
		t.Fatalf("message = %+v", m.Messages[0])
	}
}

func TestNewSMTPMailerAllowsUnauthenticatedRelay(t *testing.T) {
	m, err := mail.NewSMTPMailer(mail.Config{
		Host:   "127.0.0.1",
		Port:   1025,
		From:   "noreply@example.com",
		UseTLS: false,
	})
	if err != nil || m == nil {
		t.Fatalf("NewSMTPMailer without credentials failed: (%v, %v)", m, err)
	}
}
