package service

import (
	"context"
	"net"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func webhookLookupReturning(addrs ...string) func(context.Context, string) ([]net.IPAddr, error) {
	return func(context.Context, string) ([]net.IPAddr, error) {
		out := make([]net.IPAddr, 0, len(addrs))
		for _, raw := range addrs {
			out = append(out, net.IPAddr{IP: net.ParseIP(raw)})
		}
		return out, nil
	}
}

func TestValidateWebhookURLRejectsReservedLiterals(t *testing.T) {
	svc := &WebhookService{}
	for _, raw := range []string{
		"https://0.0.0.0/hook", "https://100.64.0.1/hook", "https://192.0.0.8/hook",
		"https://198.18.0.1/hook", "https://240.0.0.1/hook", "https://224.0.0.1/hook",
		"https://[::]/hook", "https://[64:ff9b::10.0.0.5]/hook", "https://[::ffff:10.0.0.5]/hook",
	} {
		if _, err := svc.validateWebhookURL(context.Background(), raw); !isServiceCode(err, response.CodeValidation) {
			t.Errorf("%s: err = %v, want VALIDATION_ERROR", raw, err)
		}
	}
}

func TestValidateWebhookURLResolvesHostAndRequiresAllPublic(t *testing.T) {
	cases := []struct {
		name  string
		url   string
		addrs []string
	}{
		{name: "private", url: "https://hooks.example.com/iam", addrs: []string{"10.0.0.5"}},
		{name: "cgnat", url: "https://hooks.example.com/iam", addrs: []string{"100.64.0.1"}},
		{name: "nat64", url: "https://hooks.example.com/iam", addrs: []string{"64:ff9b::10.0.0.5"}},
		// 公有 + 私有混合也必须整体拒绝，不能只挑安全的那个。
		{name: "mixed", url: "https://hooks.example.com/iam", addrs: []string{"93.184.216.34", "192.168.1.1"}},
		{name: "empty", url: "https://hooks.example.com/iam", addrs: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &WebhookService{lookup: webhookLookupReturning(tc.addrs...)}
			if _, err := svc.validateWebhookURL(context.Background(), tc.url); !isServiceCode(err, response.CodeValidation) {
				t.Fatalf("err = %v, want VALIDATION_ERROR", err)
			}
		})
	}

	svc := &WebhookService{lookup: webhookLookupReturning("93.184.216.34", "2606:4700:4700::1111")}
	got, err := svc.validateWebhookURL(context.Background(), "https://hooks.example.com/iam")
	if err != nil {
		t.Fatalf("public host rejected: %v", err)
	}
	if got != "https://hooks.example.com/iam" {
		t.Fatalf("url = %q", got)
	}
}

func TestValidateWebhookURLFailsClosedOnLookupError(t *testing.T) {
	svc := &WebhookService{lookup: func(context.Context, string) ([]net.IPAddr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "hooks.example.com"}
	}}
	if _, err := svc.validateWebhookURL(context.Background(), "https://hooks.example.com/iam"); !isServiceCode(err, response.CodeValidation) {
		t.Fatalf("err = %v, want VALIDATION_ERROR", err)
	}
}

func TestValidateWebhookURLDoesNotResolveLocalhostNames(t *testing.T) {
	called := false
	svc := &WebhookService{lookup: func(context.Context, string) ([]net.IPAddr, error) {
		called = true
		return nil, nil
	}}
	for _, raw := range []string{"https://localhost/hook", "https://a.localhost/hook", "https://LOCALHOST./hook"} {
		if _, err := svc.validateWebhookURL(context.Background(), raw); !isServiceCode(err, response.CodeValidation) {
			t.Fatalf("%s: err = %v, want VALIDATION_ERROR", raw, err)
		}
	}
	if called {
		t.Fatal("localhost names must be rejected before DNS resolution")
	}
}

func TestWebhookUpdateRejectsPrivateResolutionBeforeWrite(t *testing.T) {
	repo := activeWebhookRepo("enc:v1:old-ciphertext")
	svc := newWebhookService(repo, &recordingWebhookPublisher{})
	svc.lookup = webhookLookupReturning("10.0.0.5")
	ctx := domain.WithTenant(context.Background(), "t_1")

	_, err := svc.Update(ctx, "wh_1", WebhookInput{URL: "https://rebind.example.com/hook", Secret: "rotated"})
	if !isServiceCode(err, response.CodeValidation) {
		t.Fatalf("err = %v, want VALIDATION_ERROR", err)
	}
	if repo.updateCalls != 0 {
		t.Fatalf("update calls = %d, want 0", repo.updateCalls)
	}
	if repo.hooks["wh_1"].URL != "https://hooks.example.com/iam" {
		t.Fatalf("stored url changed: %q", repo.hooks["wh_1"].URL)
	}
}
