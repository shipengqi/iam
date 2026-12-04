package accountrecovery

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantbranding"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
)

func TestResetEmailUsesRendererSubjectPublishedBrandAndLanguageFallback(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, mailer, _, _ := newTestService(users)
	svc.SetMinWait(0)
	svc.SetMailTemplates(nil, tenantbranding.StaticReader{Brand: tenantbranding.Brand{
		Brand: mail.Brand{
			ProductName: "Acme <b>ID</b>", OrganizationName: "Acme",
			PrimaryColor: "#ABCDEF", Copyright: "© Acme",
		},
		Locales: []string{"en-US"},
	}})

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	if mailer.Count() != 1 {
		t.Fatalf("mails = %d", mailer.Count())
	}
	msg := mailer.Messages[0]
	if msg.Subject != "Reset your password" || msg.Body == "" {
		t.Fatalf("unexpected rendered mail: %+v", msg)
	}
	if !strings.Contains(msg.Body, "Acme &lt;b&gt;ID&lt;/b&gt;") || strings.Contains(msg.Body, "<b>ID</b>") {
		t.Fatalf("brand text must be escaped: %s", msg.Body)
	}
	if !strings.Contains(msg.Body, "#ABCDEF") || !strings.Contains(msg.Body, "15 minute(s)") {
		t.Fatalf("brand color or effective TTL missing: %s", msg.Body)
	}
	if !strings.Contains(msg.Body, "token=") || !strings.Contains(msg.Body, "tenant_id=t1") {
		t.Fatalf("reset link missing: %s", msg.Body)
	}
}

func TestUserPreferredLanguageOverridesTenantLocale(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	u.PreferredLanguage = "zh-CN"
	users.add(u)
	svc, mailer, _, _ := newTestService(users)
	svc.SetMinWait(0)
	svc.SetMailTemplates(nil, tenantbranding.StaticReader{Brand: tenantbranding.Brand{
		Brand: mail.Brand{ProductName: "Acme"}, Locales: []string{"en-US"},
	}})

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	if got := mailer.Messages[0].Subject; got != "重置你的密码" {
		t.Fatalf("subject = %q, want user-preferred language", got)
	}
}

type errorRenderer struct{}

func (errorRenderer) Render(mail.RenderSpec) (string, string, error) {
	return "", "", errors.New("renderer unavailable")
}

func TestRenderFailureIsAuditedAsDeliveryFailure(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, mailer, _, _ := newTestService(users)
	queue := &notify.NoopQueue{}
	svc.SetDelivery(queue, notify.NewAuditor(queue))
	svc.SetMailTemplates(errorRenderer{}, nil)
	svc.SetMinWait(0)

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com")); err != nil {
		t.Fatalf("render failure must stay hidden from public response: %v", err)
	}
	if mailer.Count() != 0 {
		t.Fatalf("render failure must not send mail, got %d", mailer.Count())
	}
	if facts := auditFacts(t, queue); facts["account.recovery_delivery"] != "failure" {
		t.Fatalf("render failure must be audited as failure: %v", facts)
	}
	for _, event := range queue.Events {
		if event.Type == mq.EventNotification {
			t.Fatal("failed render published a notification")
		}
	}
}

func TestResetLinkUsesSharedPageContract(t *testing.T) {
	users := newTestUsers()
	users.add(activeUser("u1", "alice@example.com", "Old!Pass123"))
	svc, mailer, _, _ := newTestService(users)
	svc.pagesURL = "https://pages.acme.com/portal/?old=1#frag"
	svc.SetMinWait(0)

	if err := svc.RequestReset(domain.WithTenant(context.Background(), "t1"), resetReq("alice@example.com")); err != nil {
		t.Fatal(err)
	}
	body := mailer.Messages[0].Body
	if !strings.Contains(body, "/portal/reset-password?tenant_id=t1&amp;token=") {
		t.Fatalf("path prefix/tenant/token missing: %s", body)
	}
	if strings.Contains(body, "old=1") || strings.Contains(body, "#frag") ||
		strings.Contains(body, "api_base") || strings.Contains(body, "issuer") {
		t.Fatalf("link carried unrelated parameters: %s", body)
	}
}

func TestPasswordChangedNoticeUsesRenderedSubject(t *testing.T) {
	users := newTestUsers()
	u := activeUser("u1", "alice@example.com", "Old!Pass123")
	u.PreferredLanguage = "en-GB"
	users.add(u)
	svc, mailer, _, _ := newTestService(users)
	svc.SetMinWait(0)
	ctx := domain.WithTenant(context.Background(), "t1")
	token := extractToken(t, svc, ctx)
	if err := svc.Reset(ctx, token, "New!Pass456"); err != nil {
		t.Fatal(err)
	}
	if mailer.Count() != 2 {
		t.Fatalf("mails = %d, want reset link + changed notice", mailer.Count())
	}
	if got := mailer.Messages[1].Subject; got != "Your password was changed" {
		t.Fatalf("changed notice subject = %q", got)
	}
}
