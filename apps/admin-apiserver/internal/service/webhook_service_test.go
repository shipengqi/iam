package service_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func TestWebhookURLSSRFProtection(t *testing.T) {
	svc := service.NewWebhookService(nil, nil)
	ctx := domain.WithTenant(context.Background(), "t_wh")

	bad := []string{
		"http://example.com/hook", "https://localhost/hook", "https://127.0.0.1/hook",
		"https://10.0.0.1/hook", "https://192.168.1.1/hook", "https://user:pw@example.com/hook",
		"not-a-url", "",
		// ADMIN-17：未指定、CGNAT、基准测试、保留段、组播、NAT64 与 4-in-6 映射。
		"https://0.0.0.0/hook", "https://100.64.0.1/hook", "https://192.0.0.8/hook",
		"https://198.18.0.1/hook", "https://240.0.0.1/hook", "https://224.0.0.1/hook",
		"https://[::]/hook", "https://[::1]/hook", "https://[64:ff9b::10.0.0.5]/hook",
		"https://[::ffff:10.0.0.5]/hook", "https://LOCALHOST./hook",
	}
	for _, raw := range bad {
		_, err := svc.Create(ctx, service.WebhookInput{URL: raw, Events: []string{"*"}, Secret: "s"})
		if !isCode(err, response.CodeValidation) {
			t.Errorf("URL %q: got %v, want VALIDATION_ERROR", raw, err)
		}
	}
}

func TestWebhookEventsWhitelist(t *testing.T) {
	svc := service.NewWebhookService(nil, nil)
	ctx := domain.WithTenant(context.Background(), "t_wh")
	// 公网 IP 字面量不触发 DNS，事件白名单校验保持确定性。
	base := service.WebhookInput{URL: "https://93.184.216.34/iam", Secret: "s"}

	// R10：只有 worker 实际可投递的事件（audit.logged/domain.changed/webhook.deliver）
	// 及匹配它们的前缀/通配可订阅；不可投递事件和通知事件必须被拒绝。
	invalid := [][]string{
		nil, {}, {"unknown.event"}, {"audit.*", "bogus"}, {"bogus.*"},
		{"user.changed"}, {"user.*"}, {"policy.changed"}, {"policy.*"},
		{"branding.changed"}, {"jwks.rotated"}, {"notification.send"}, {"notification.*"},
	}
	for _, events := range invalid {
		in := base
		in.Events = events
		_, err := svc.Create(ctx, in)
		if !isCode(err, response.CodeValidation) {
			t.Errorf("events %v: got %v, want VALIDATION_ERROR", events, err)
		}
	}

	// 可投递事件、匹配它们的前缀通配与 * 必须通过事件白名单校验
	// （未注入 repo 时推进到 STATE_UNAVAILABLE，而非 VALIDATION_ERROR）。
	valid := [][]string{
		{"*"}, {"audit.*"}, {"domain.*"}, {"webhook.*"},
		{"audit.logged"}, {"domain.changed"}, {"webhook.deliver"},
	}
	for _, validEvents := range valid {
		in := base
		in.Events = validEvents
		_, err := svc.Create(ctx, in)
		if !isCode(err, response.CodeStateUnavailable) {
			t.Errorf("valid events %v: got %v, want STATE_UNAVAILABLE (past validation)", validEvents, err)
		}
	}
}

func TestWebhookFailClosedWithoutRepo(t *testing.T) {
	svc := service.NewWebhookService(nil, nil)
	if _, err := svc.List(context.Background()); !isCode(err, response.CodeTenantMissing) {
		t.Fatalf("List without tenant: %v", err)
	}
	ctx := domain.WithTenant(context.Background(), "t_wh")
	if _, err := svc.List(ctx); !isCode(err, response.CodeStateUnavailable) {
		t.Fatalf("List without repo: %v", err)
	}
	// secret 为空必须拒绝，不能创建出无法签名的订阅。
	_, err := svc.Create(ctx, service.WebhookInput{URL: "https://93.184.216.34", Events: []string{"*"}})
	if !isCode(err, response.CodeValidation) || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("Create without secret: %v", err)
	}
}
