package webauthn

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/redis/go-redis/v9"
)

// 端到端：真实 Postgres + Redis 下完成 Passkey 注册、断言与签名计数器更新。
func TestE2EWebAuthnWithRealInfrastructure(t *testing.T) {
	dsn := os.Getenv("E2E_DB_DSN")
	if dsn == "" {
		dsn = os.Getenv("TEST_PG_DSN")
	}
	addr := os.Getenv("E2E_REDIS_ADDR")
	if addr == "" {
		addr = os.Getenv("TEST_REDIS_ADDR")
	}
	if dsn == "" || addr == "" {
		t.Skip("E2E_DB_DSN / E2E_REDIS_ADDR not set")
	}
	gdb, err := db.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: addr})
	defer rdb.Close()
	store := db.New(gdb)
	// 自建租户/用户，避免 E2E 依赖历史遗留种子数据。
	var tenantCount int64
	_ = gdb.Model(&domain.Tenant{}).Where("id = ?", "t_test").Count(&tenantCount).Error
	if tenantCount == 0 {
		now := time.Now().UTC()
		if err := gdb.Create(&domain.Tenant{
			ID: "t_test", Code: "e2e-tenant", Name: "E2E Tenant", Status: "active",
			AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
			CreatedAt: now, UpdatedAt: now,
		}).Error; err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	userID := "u_webauthn_e2e"
	// 物理删：users 是 gorm.DeletedAt 软删，普通 Delete 会留下主键/phone 占用的
	// 幽灵行，导致重复跑 E2E 时 Create 撞 users_pkey / idx_users_tenant_phone。
	cleanup := func() {
		if err := gdb.Exec("DELETE FROM recovery_codes WHERE tenant_id = ? AND batch_id IN (SELECT id FROM recovery_batches WHERE tenant_id = ? AND user_id = ?)", "t_test", "t_test", userID).Error; err != nil {
			t.Error("recovery fixture cleanup failed")
		}
		for _, table := range []string{"recovery_batches", "webauthn_credentials", "authenticators", "users"} {
			field := "user_id"
			if table == "users" {
				field = "id"
			}
			if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ? AND "+field+" = ?", "t_test", userID).Error; err != nil {
				t.Errorf("%s fixture cleanup failed", table)
			}
		}
	}
	cleanup()
	now := time.Now().UTC()
	if err := gdb.Create(&domain.User{
		ID: userID, TenantID: "t_test", Username: "webauthn-e2e", Phone: "13600000001",
		DisplayName: "WebAuthn E2E", Status: "active", PasswordHash: "hash",
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("create user: %v", err)
	}
	defer cleanup()

	manager, err := NewManager(
		Config{RPID: "localhost", RPDisplayName: "IAM E2E", RPOrigins: []string{"http://localhost:5173"}},
		NewGormUserStore(store), NewGormCredentialStore(store), NewRedisSessionStore(rdb),
	)
	if err != nil {
		t.Fatal(err)
	}
	credStore := NewGormCredentialStore(store)
	defer func() {
		creds, _ := credStore.List(context.Background(), "t_test", userID)
		for _, cred := range creds {
			_ = credStore.Delete(context.Background(), "t_test", userID, cred.ID)
		}
	}()
	ctx := context.Background()
	va := newVirtualAuthenticator(t)

	options, sessionID, err := manager.BeginRegistration(ctx, "t_test", userID)
	if err != nil {
		t.Fatalf("BeginRegistration: %v", err)
	}
	creation := options.(protocol.PublicKeyCredentialCreationOptions)
	if _, err := manager.FinishRegistration(ctx, "t_test", userID, sessionID, va.registrationResponse(creation.Challenge.String())); err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	before, err := credStore.List(ctx, "t_test", userID)
	if err != nil || len(before) == 0 {
		t.Fatalf("credential not persisted: %d %v", len(before), err)
	}

	options, sessionID, err = manager.BeginLogin(ctx, "t_test", "webauthn-e2e")
	if err != nil {
		t.Fatalf("BeginLogin: %v", err)
	}
	va.counter = 1
	assertion := options.(protocol.PublicKeyCredentialRequestOptions)
	user, err := manager.FinishLogin(ctx, "t_test", sessionID, va.assertionResponse(assertion.Challenge.String(), userID))
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if user.ID != userID {
		t.Fatalf("unexpected user: %s", user.ID)
	}
	after, err := credStore.List(ctx, "t_test", userID)
	if err != nil || len(after) == 0 || after[0].Authenticator.SignCount <= before[0].Authenticator.SignCount {
		t.Fatalf("sign counter not updated: before=%+v after=%+v err=%v", before, after, err)
	}

	// 断言成功后可创建 SSO Session（与 HTTP 层一致）。
	sessions := sso.NewVersionedStore(sso.NewRedisStore(rdb), credentialstate.New(store))
	defer sessions.DeleteUserSessions(ctx, "t_test", userID)
	if _, err := sessions.Create(domain.WithCredentialVersion(ctx, user.CredentialVersion), "t_test", userID, time.Hour); err != nil {
		t.Fatalf("create SSO session: %v", err)
	}
}
