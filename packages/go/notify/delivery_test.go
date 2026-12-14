package notify_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/sms"
)

type stubMailer struct {
	err      error
	messages []mail.Message
}

func (m *stubMailer) Send(_ context.Context, msg mail.Message) error {
	if m.err != nil {
		return m.err
	}
	m.messages = append(m.messages, msg)
	return nil
}

type stubSMS struct {
	err      error
	messages []sms.Message
}

func (s *stubSMS) Send(_ context.Context, msg sms.Message) error {
	if s.err != nil {
		return s.err
	}
	s.messages = append(s.messages, msg)
	return nil
}

func TestDeliveryRoutingTable(t *testing.T) {
	providerErr := errors.New("provider rejected request")
	tests := []struct {
		name         string
		channel      string
		data         map[string]string
		mailErr      error
		smsErr       error
		noMailer     bool
		noSMS        bool
		noSubject    bool
		wantMail     int
		wantSMS      int
		wantBody     string
		wantParams   map[string]string
		wantUnknown  bool
		wantAnyError bool
	}{
		{
			name: "email uses explicit body", channel: "email",
			data:     map[string]string{"body": "<h1>hi</h1>"},
			wantMail: 1, wantBody: "<h1>hi</h1>",
		},
		{
			name: "email falls back to template body", channel: "email",
			wantMail: 1, wantBody: "notification: welcome",
		},
		{
			name: "empty channel defaults to email", channel: "",
			wantMail: 1, wantBody: "notification: welcome",
		},
		{
			name: "sms maps template parameters", channel: "sms",
			data:    map[string]string{"sign_name": "IAM", "params": `{"code":"123456"}`},
			wantSMS: 1, wantParams: map[string]string{"code": "123456"},
		},
		{
			name: "email without subject is a local validation error", channel: "email",
			noSubject: true, wantAnyError: true,
		},
		{
			name: "unknown channel is a local validation error", channel: "push",
			wantAnyError: true,
		},
		{
			name: "missing mailer is a local validation error", noMailer: true,
			wantAnyError: true,
		},
		{
			name: "missing sms sender is a local validation error", channel: "sms", noSMS: true,
			wantAnyError: true,
		},
		{
			name: "mail provider failure is classified unknown", mailErr: providerErr,
			wantAnyError: true, wantUnknown: true,
		},
		{
			name: "sms provider failure is classified unknown", channel: "sms", smsErr: providerErr,
			wantAnyError: true, wantUnknown: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mailer := &stubMailer{err: tt.mailErr}
			sender := &stubSMS{err: tt.smsErr}
			delivery := notify.Delivery{Mailer: mailer, SMS: sender}
			if tt.noMailer {
				delivery.Mailer = nil
			}
			if tt.noSMS {
				delivery.SMS = nil
			}
			note := notify.Notification{
				TenantID: "t_1", Channel: tt.channel, To: "receiver", Subject: "Welcome",
				Template: "welcome", Data: tt.data,
			}
			if tt.noSubject {
				note.Subject = ""
			}
			err := delivery.Send(context.Background(), note)
			if tt.wantAnyError && err == nil {
				t.Fatal("expected an error")
			}
			if !tt.wantAnyError && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := errors.Is(err, notify.ErrDeliveryUnknown); got != tt.wantUnknown {
				t.Fatalf("ErrDeliveryUnknown = %v, want %v (err=%v)", got, tt.wantUnknown, err)
			}
			if len(mailer.messages) != tt.wantMail || len(sender.messages) != tt.wantSMS {
				t.Fatalf("mail=%d sms=%d, want %d/%d", len(mailer.messages), len(sender.messages), tt.wantMail, tt.wantSMS)
			}
			if tt.wantMail == 1 {
				if mailer.messages[0].Body != tt.wantBody {
					t.Fatalf("body = %q, want %q", mailer.messages[0].Body, tt.wantBody)
				}
				if mailer.messages[0].Subject != "Welcome" {
					t.Fatalf("subject = %q, want explicit Notification.Subject", mailer.messages[0].Subject)
				}
			}
			if tt.wantSMS == 1 {
				if got := sender.messages[0]; got.Params["code"] != tt.wantParams["code"] || got.TemplateCode != "welcome" {
					t.Fatalf("sms = %+v", got)
				}
			}
		})
	}
}

func TestNotifierDirectUsesDeliveryClassification(t *testing.T) {
	providerErr := errors.New("smtp down")
	notifier := notify.NewNotifier(&stubMailer{err: providerErr}, nil)
	notifier.SetRecordSent(true)
	err := notifier.Send(context.Background(), notify.Notification{
		TenantID: "t_1", Channel: "email", To: "a@example.com", Subject: "Welcome", Template: "welcome",
	})
	if !errors.Is(err, notify.ErrDeliveryUnknown) {
		t.Fatalf("direct send did not classify provider failure: %v", err)
	}
	if len(notifier.Sent()) != 0 {
		t.Fatalf("failed delivery recorded as sent: %+v", notifier.Sent())
	}
}
