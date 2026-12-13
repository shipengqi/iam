package consumer_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/worker/internal/consumer"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// TestGormWebhookStoreSubscription 在真实数据库上验证显式投递的订阅解析：
// 租户隔离、只解析启用中的订阅、密钥在读取时解密、删除后返回 gone 哨兵。
func TestGormWebhookStoreSubscription(t *testing.T) {
	gdb, ctx, tenant, _ := dbtest.New(t)
	t.Setenv("IDP_ENCRYPTION_KEY", "0123456789abcdef0123456789abcdef")

	encrypted, err := secret.Encrypt("db-signing-secret")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if encrypted == "db-signing-secret" {
		t.Fatal("secret was not encrypted")
	}
	now := time.Now().UTC()
	for _, hook := range []*domain.Webhook{
		{ID: "wh_active_" + tenant, TenantID: tenant, URL: "https://hooks.example.com/active", Events: `["*"]`, Secret: encrypted, Status: "active", CreatedAt: now},
		{ID: "wh_paused_" + tenant, TenantID: tenant, URL: "https://hooks.example.com/paused", Events: `["*"]`, Secret: encrypted, Status: "inactive", CreatedAt: now},
	} {
		if err := gdb.Create(hook).Error; err != nil {
			t.Fatalf("create webhook fixture: %v", err)
		}
	}

	store := consumer.NewGormWebhookStore(db.New(gdb))

	sub, err := store.Subscription(ctx, tenant, "wh_active_"+tenant)
	if err != nil {
		t.Fatalf("Subscription: %v", err)
	}
	if sub.Secret != "db-signing-secret" {
		t.Fatalf("secret = %q, want the decrypted value", sub.Secret)
	}
	if sub.URL != "https://hooks.example.com/active" || len(sub.Events) != 1 || sub.Events[0] != "*" {
		t.Fatalf("subscription = %+v", sub)
	}

	// 停用的订阅没有投递目标。
	if _, err := store.Subscription(ctx, tenant, "wh_paused_"+tenant); !errors.Is(err, consumer.ErrWebhookSubscriptionGone) {
		t.Fatalf("inactive subscription: %v", err)
	}
	// 跨租户按 ID 取不到：租户过滤来自 context，不接受调用方自报。
	if _, err := store.Subscription(domain.WithTenant(context.Background(), "t_other"), "t_other", "wh_active_"+tenant); !errors.Is(err, consumer.ErrWebhookSubscriptionGone) {
		t.Fatalf("cross-tenant subscription: %v", err)
	}
	if _, err := store.Subscription(ctx, tenant, "wh_missing"); !errors.Is(err, consumer.ErrWebhookSubscriptionGone) {
		t.Fatalf("missing subscription: %v", err)
	}

	// fanout 仍只看到启用中的订阅，且密钥已解密。
	subs, err := store.ActiveSubscriptions(ctx, tenant)
	if err != nil || len(subs) != 1 || subs[0].ID != "wh_active_"+tenant || subs[0].Secret != "db-signing-secret" {
		t.Fatalf("ActiveSubscriptions = %+v, %v", subs, err)
	}
}
