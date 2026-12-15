package accountrecovery

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/notify"
	"github.com/iam-platform/iam/packages/go/platform/mail"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

func TestManagementVerificationQueuesEmailAndAuditsActor(t *testing.T) {
	users := newTestUsers()
	users.add(&domain.User{ID: "u1", TenantID: "t1", Email: "alice@example.com", Status: "active"})
	svc, _, _, _ := newTestService(users)
	queue := &notify.NoopQueue{}
	svc.publisher, svc.auditor = queue, notify.NewAuditor(queue)
	ctx := domain.WithTenant(context.Background(), "t1")
	if err := svc.SendVerification(ctx, "u1", "admin1"); err != nil {
		t.Fatal(err)
	}
	if queue.Count() != 2 {
		t.Fatalf("expected intent audit and notification, got %d", queue.Count())
	}
	var audit notify.AuditEvent
	if err := json.Unmarshal(queue.Events[0].Payload, &audit); err != nil {
		t.Fatal(err)
	}
	if audit.ActorID != "admin1" || audit.Resource != "u1" || audit.Action != "account.verification_requested" {
		t.Fatalf("wrong audit: %+v", audit)
	}
	if strings.Contains(string(queue.Events[0].Payload), "alice@example.com") || strings.Contains(string(queue.Events[0].Payload), "token=") {
		t.Fatal("audit leaked recovery secrets")
	}
	var note notify.Notification
	if queue.Events[1].Type != mq.EventNotification {
		t.Fatal("not a notification")
	}
	if err := json.Unmarshal(queue.Events[1].Payload, &note); err != nil {
		t.Fatal(err)
	}
	if note.Subject != "验证你的邮箱" || note.Template != string(mail.KindEmailVerify) {
		t.Fatalf("subject/template = %q/%q, want rendered subject + template id", note.Subject, note.Template)
	}
	if !strings.Contains(note.Data["body"], "24 小时") || !strings.Contains(note.Data["body"], "tenant_id=t1") {
		t.Fatalf("wrong TTL or tenant link: %s", note.Data["body"])
	}
	queue.SetFail(true)
	err := svc.SendVerification(ctx, "u1", "admin1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 503 {
		t.Fatalf("queue failure must not claim success: %v", err)
	}
}

func TestManagementVerificationRejectsCrossTenantAccount(t *testing.T) {
	users := newTestUsers()
	users.add(&domain.User{ID: "u1", TenantID: "other", Email: "alice@example.com", Status: "active"})
	svc, mailer, _, _ := newTestService(users)
	err := svc.SendVerification(domain.WithTenant(context.Background(), "t1"), "u1", "admin1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 404 || mailer.Count() != 0 {
		t.Fatalf("cross-tenant verification must not deliver: %v", err)
	}
}

// TestManagementVerificationMissingAccountIs404 守护 AUTH-31：仓储以
// usecase.ErrUserNotFound 表达「账号不存在」，管理面必须回 404，而不是把它
// 折成 503「状态不可用」——后者既误导管理员，也让 404 分支永远不可达。
func TestManagementVerificationMissingAccountIs404(t *testing.T) {
	users := newTestUsers()
	svc, mailer, _, _ := newTestService(users)
	err := svc.SendVerification(domain.WithTenant(context.Background(), "t1"), "absent", "admin1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 404 || apiErr.Code != response.CodeNotFound {
		t.Fatalf("missing account = %v, want 404 NOT_FOUND", err)
	}
	if mailer.Count() != 0 {
		t.Fatalf("missing account must not deliver, got %d emails", mailer.Count())
	}
}

// TestManagementVerificationStoreFailureStays503：只有「不存在」才映射 404；
// 仓储的其它失败仍必须是 503，不能被新分支顺带改写。
func TestManagementVerificationStoreFailureStays503(t *testing.T) {
	base := newTestUsers()
	base.add(&domain.User{ID: "u1", TenantID: "t1", Email: "alice@example.com", Status: "active"})
	svc, mailer := newManagementServiceWithReader(&failingGetByIDUsers{testUsers: base, err: errors.New("db unavailable")}, base)
	err := svc.SendVerification(domain.WithTenant(context.Background(), "t1"), "u1", "admin1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 503 || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("store failure = %v, want 503 STATE_UNAVAILABLE", err)
	}
	if mailer.Count() != 0 {
		t.Fatalf("failed lookup must not deliver, got %d emails", mailer.Count())
	}
}

// failingGetByIDUsers 让 GetByID 返回非「不存在」的错误，其余能力沿用内存桩。
type failingGetByIDUsers struct {
	*testUsers
	err error
}

func (s *failingGetByIDUsers) GetByID(context.Context, string) (*domain.User, error) {
	return nil, s.err
}

// newManagementServiceWithReader 用自定义 UserReader 构造服务：newTestService 只接受
// 具体的 *testUsers，无法表达「GetByID 返回非 NotFound 错误」这一失败注入。
func newManagementServiceWithReader(users UserReader, base *testUsers) (*Service, *mail.NoopMailer) {
	adm := tenantadmission.NewStubAdmission()
	adm.SetAdmitted(tenantadmission.NewAdmission(domain.DefaultTenantConfig(), "", 1))
	mailer := &mail.NoopMailer{}
	svc := NewService(Deps{
		Users: users, Writer: base, Store: NewMemoryStore(), Throttle: allowThrottle{},
		Captchas: allowCaptcha{}, Mailer: mailer, Admission: adm,
		Completion: NewMemoryCompletion(base, base), Sessions: sso.NewMemoryStore(),
		PagesURL: "http://localhost:5173",
		Auditor:  notify.NewAuditor(&notify.NoopQueue{}),
		Renderer: mail.NewTemplateRenderer(),
		Brands:   tenantbranding.StaticReader{Config: tenantbranding.Default("t1")},
	})
	return svc, mailer
}
