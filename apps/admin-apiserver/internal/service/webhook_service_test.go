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
	base := service.WebhookInput{URL: "https://hooks.example.com/iam", Secret: "s"}

	for _, events := range [][]string{nil, {}, {"unknown.event"}, {"audit.*", "bogus"}} {
		in := base
		in.Events = events
		_, err := svc.Create(ctx, in)
		if !isCode(err, response.CodeValidation) {
			t.Errorf("events %v: got %v, want VALIDATION_ERROR", events, err)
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
	_, err := svc.Create(ctx, service.WebhookInput{URL: "https://hooks.example.com", Events: []string{"*"}})
	if !isCode(err, response.CodeValidation) || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("Create without secret: %v", err)
	}
}
