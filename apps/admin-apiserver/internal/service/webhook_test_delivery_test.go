package service

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// fakeWebhookRepo 是 webhookStore 的内存实现，让测试投递路径不需要数据库。
type fakeWebhookRepo struct {
	hooks map[string]*domain.Webhook
	err   error
	// updateCalls 记录订阅写入口的调用次数：配置与密钥必须一次写入。
	updateCalls int
	// failUpdate 只让 Update 失败，用于验证失败时没有半写入。
	failUpdate error
}

func (r *fakeWebhookRepo) Create(_ context.Context, hook *domain.Webhook) error {
	if r.err != nil {
		return r.err
	}
	r.hooks[hook.ID] = hook
	return nil
}

func (r *fakeWebhookRepo) Get(_ context.Context, id string) (*domain.Webhook, error) {
	if r.err != nil {
		return nil, r.err
	}
	hook, ok := r.hooks[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	copied := *hook
	return &copied, nil
}

func (r *fakeWebhookRepo) List(context.Context) ([]domain.Webhook, error) {
	out := make([]domain.Webhook, 0, len(r.hooks))
	for _, hook := range r.hooks {
		out = append(out, *hook)
	}
	return out, r.err
}

func (r *fakeWebhookRepo) Update(_ context.Context, hook *domain.Webhook) error {
	r.updateCalls++
	if r.failUpdate != nil {
		return r.failUpdate
	}
	if r.err != nil {
		return r.err
	}
	copied := *hook
	r.hooks[hook.ID] = &copied
	return nil
}

func (r *fakeWebhookRepo) Delete(context.Context, string) error { return r.err }

func (r *fakeWebhookRepo) DeliveryRecords(context.Context, string, int) ([]deliveryledger.DeliveryRecord, error) {
	return nil, r.err
}

// recordingWebhookPublisher 记录写进 outbox 的事件，替代真实 outbox.Writer。
type recordingWebhookPublisher struct {
	topic string
	event mq.Event
	calls int
	err   error
}

func (p *recordingWebhookPublisher) Publish(_ context.Context, topic string, event mq.Event) error {
	p.calls++
	p.topic = topic
	p.event = event
	return p.err
}

func isServiceCode(err error, want string) bool {
	api, ok := err.(*response.APIError)
	return ok && api.Code == want
}

func activeWebhookRepo(secretCiphertext string) *fakeWebhookRepo {
	return &fakeWebhookRepo{hooks: map[string]*domain.Webhook{
		"wh_1": {
			ID: "wh_1", TenantID: "t_1", URL: "https://hooks.example.com/iam",
			Events: `["*"]`, Secret: secretCiphertext, Status: repository.WebhookStatusActive,
		},
	}}
}

// TestWebhookTestPublishesReferenceWithoutSecret 是 ADMIN-11 的回归用例：
// outbox/MQ 载荷只能引用订阅 ID，不得携带明文密钥、密文或 URL。
func TestWebhookTestPublishesReferenceWithoutSecret(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	const plaintext = "wh-signing-plaintext"
	encrypted, err := secret.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if encrypted == plaintext {
		t.Fatal("secret was not encrypted")
	}

	pub := &recordingWebhookPublisher{}
	svc := newWebhookService(activeWebhookRepo(encrypted), pub)
	ctx := domain.WithTenant(context.Background(), "t_1")

	eventID, err := svc.Test(ctx, "wh_1")
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if eventID == "" {
		t.Fatal("test delivery must return an envelope ID for tracing")
	}
	if pub.calls != 1 || pub.topic != "webhook" {
		t.Fatalf("publish calls=%d topic=%q", pub.calls, pub.topic)
	}
	if pub.event.ID != eventID || pub.event.Type != mq.EventWebhook || pub.event.TenantID != "t_1" {
		t.Fatalf("envelope = %+v", pub.event)
	}

	payload := string(pub.event.Payload)
	for _, forbidden := range []string{plaintext, secret.Prefix, "hooks.example.com"} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("outbox payload must not contain %q: %s", forbidden, payload)
		}
	}

	var delivery deliveryledger.WebhookDelivery
	if err := json.Unmarshal(pub.event.Payload, &delivery); err != nil {
		t.Fatalf("decode delivery: %v", err)
	}
	if delivery.WebhookID != "wh_1" {
		t.Fatalf("webhook_id = %q", delivery.WebhookID)
	}
	if delivery.Event.ID != eventID || delivery.Event.Type != mq.EventWebhook {
		t.Fatalf("nested event = %+v", delivery.Event)
	}
	// 被投递的事件本身仍然说明这是哪个订阅的测试。
	if !strings.Contains(string(delivery.Event.Payload), `"webhook_id":"wh_1"`) {
		t.Fatalf("nested payload = %s", delivery.Event.Payload)
	}
}

// TestWebhookTestDoesNotDecryptSecret 证明管理端不再解密密钥：
// 即使库里的密文已损坏（密钥轮换），测试投递仍应只写引用。
func TestWebhookTestDoesNotDecryptSecret(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	pub := &recordingWebhookPublisher{}
	svc := newWebhookService(activeWebhookRepo("enc:v1:not-a-valid-ciphertext"), pub)

	if _, err := svc.Test(domain.WithTenant(context.Background(), "t_1"), "wh_1"); err != nil {
		t.Fatalf("test delivery must not depend on decrypting the secret: %v", err)
	}
	if pub.calls != 1 {
		t.Fatalf("publish calls = %d", pub.calls)
	}
}

func TestWebhookTestRejectsInactiveSubscription(t *testing.T) {
	repo := activeWebhookRepo("enc:v1:x")
	repo.hooks["wh_1"].Status = repository.WebhookStatusInactive
	pub := &recordingWebhookPublisher{}
	svc := newWebhookService(repo, pub)

	_, err := svc.Test(domain.WithTenant(context.Background(), "t_1"), "wh_1")
	if !isServiceCode(err, response.CodeConflict) {
		t.Fatalf("Test on inactive subscription: %v", err)
	}
	if pub.calls != 0 {
		t.Fatalf("inactive subscription must not publish, calls=%d", pub.calls)
	}
}

func TestWebhookTestRequiresSubscribedEvent(t *testing.T) {
	repo := activeWebhookRepo("enc:v1:x")
	repo.hooks["wh_1"].Events = `["audit.logged"]`
	pub := &recordingWebhookPublisher{}
	svc := newWebhookService(repo, pub)

	_, err := svc.Test(domain.WithTenant(context.Background(), "t_1"), "wh_1")
	if !isServiceCode(err, response.CodeValidation) {
		t.Fatalf("Test without webhook.deliver: %v", err)
	}
	if pub.calls != 0 {
		t.Fatalf("unsubscribed event must not publish, calls=%d", pub.calls)
	}
}

func TestWebhookTestFailsClosedWithoutTenantOrPublisher(t *testing.T) {
	pub := &recordingWebhookPublisher{}
	svc := newWebhookService(activeWebhookRepo("enc:v1:x"), pub)
	if _, err := svc.Test(context.Background(), "wh_1"); !isServiceCode(err, response.CodeTenantMissing) {
		t.Fatalf("Test without tenant: %v", err)
	}

	noPublisher := newWebhookService(activeWebhookRepo("enc:v1:x"), nil)
	if _, err := noPublisher.Test(domain.WithTenant(context.Background(), "t_1"), "wh_1"); !isServiceCode(err, response.CodeStateUnavailable) {
		t.Fatalf("Test without publisher: %v", err)
	}
}

func TestWebhookTestSurfacesPublishFailure(t *testing.T) {
	pub := &recordingWebhookPublisher{err: errors.New("outbox unavailable")}
	svc := newWebhookService(activeWebhookRepo("enc:v1:x"), pub)
	if _, err := svc.Test(domain.WithTenant(context.Background(), "t_1"), "wh_1"); err == nil {
		t.Fatal("outbox failure must not be reported as success")
	}
}

func TestWebhookTestUnknownSubscription(t *testing.T) {
	svc := newWebhookService(&fakeWebhookRepo{hooks: map[string]*domain.Webhook{}}, &recordingWebhookPublisher{})
	if _, err := svc.Test(domain.WithTenant(context.Background(), "t_1"), "wh_missing"); !isServiceCode(err, response.CodeNotFound) {
		t.Fatalf("Test on missing subscription: %v", err)
	}
}

// publicWebhookLookup 让内部单测里的域名解析保持确定性，不访问真实 DNS。
func publicWebhookLookup(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
}

// TestWebhookUpdateWritesConfigAndSecretInOneStatement 守护 ADMIN-19：
// URL/事件/状态与轮换后的密钥必须由同一次仓储写入落地。
func TestWebhookUpdateWritesConfigAndSecretInOneStatement(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	repo := activeWebhookRepo("enc:v1:old-ciphertext")
	svc := newWebhookService(repo, &recordingWebhookPublisher{})
	svc.lookup = publicWebhookLookup
	ctx := domain.WithTenant(context.Background(), "t_1")

	view, err := svc.Update(ctx, "wh_1", WebhookInput{
		URL: "https://hooks.example.com/v2", Events: []string{"audit.logged"}, Secret: "rotated-secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	if repo.updateCalls != 1 {
		t.Fatalf("update calls = %d, want a single atomic write", repo.updateCalls)
	}
	stored := repo.hooks["wh_1"]
	if stored.URL != "https://hooks.example.com/v2" {
		t.Fatalf("stored url = %q", stored.URL)
	}
	if stored.Secret == "enc:v1:old-ciphertext" || !strings.HasPrefix(stored.Secret, secret.Prefix) {
		t.Fatalf("secret was not rotated in the same write: %q", stored.Secret)
	}
	if !view.HasSecret {
		t.Fatalf("view = %+v, want has_secret", view)
	}
}

// TestWebhookUpdateFailureLeavesNoPartialWrite 守护 ADMIN-19：
// 写入失败时不能只改掉配置而留下旧密钥，也不能只换密钥而配置没变。
func TestWebhookUpdateFailureLeavesNoPartialWrite(t *testing.T) {
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
	repo := activeWebhookRepo("enc:v1:old-ciphertext")
	repo.failUpdate = errors.New("db unavailable")
	svc := newWebhookService(repo, &recordingWebhookPublisher{})
	svc.lookup = publicWebhookLookup
	ctx := domain.WithTenant(context.Background(), "t_1")

	_, err := svc.Update(ctx, "wh_1", WebhookInput{
		URL: "https://hooks.example.com/v2", Secret: "rotated-secret",
	})
	if err == nil {
		t.Fatal("failed write must not be reported as success")
	}
	stored := repo.hooks["wh_1"]
	if stored.URL != "https://hooks.example.com/iam" || stored.Secret != "enc:v1:old-ciphertext" {
		t.Fatalf("failed write left a partial change: %+v", stored)
	}
}
