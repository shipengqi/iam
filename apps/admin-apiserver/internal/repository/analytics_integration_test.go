package repository_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

func TestAnalyticsRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	const tenantID = "t_analytics_int"
	for _, table := range []string{"audit_logs", "webauthn_credentials", "authenticators", "identities", "scim_tokens", "users"} {
		if err := gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", tenantID).Error; err != nil {
			t.Fatalf("clean %s: %v", table, err)
		}
	}
	_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	defer func() {
		for _, table := range []string{"audit_logs", "webauthn_credentials", "authenticators", "identities", "scim_tokens", "users"} {
			_ = gdb.Exec("DELETE FROM "+table+" WHERE tenant_id = ?", tenantID).Error
		}
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	}()
	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{
		ID: tenantID, Code: "analytics-int", Name: "Analytics Integration", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("tenant: %v", err)
	}

	users := []*domain.User{
		{ID: "ua1", TenantID: tenantID, Username: "ua1", Phone: "13500000001", Email: "ua1@analytics.test", Status: "active"},
		{ID: "ua2", TenantID: tenantID, Username: "ua2", Phone: "13500000002", Email: "ua2@analytics.test", Status: "active", MFAEnabled: true},
		{ID: "ua3", TenantID: tenantID, Username: "ua3", Phone: "13500000003", Email: "ua3@analytics.test", Status: "suspended"},
	}
	for _, user := range users {
		if err := gdb.Create(user).Error; err != nil {
			t.Fatalf("user: %v", err)
		}
	}
	for i, userID := range []string{"ua1", "ua2"} {
		suffix := string(rune('1' + i))
		credID := "cred_a_" + suffix
		authID := "a_analytics_" + suffix
		auth := &domain.Authenticator{
			ID: authID, TenantID: tenantID, UserID: userID,
			Kind: "webauthn", Status: domain.AuthenticatorPending, CreatedAt: now,
		}
		if err := gdb.Create(auth).Error; err != nil {
			t.Fatalf("authenticator: %v", err)
		}
		cred := &domain.WebAuthnCredential{
			ID: credID, TenantID: tenantID, UserID: userID, AuthenticatorID: authID,
			CredentialID: []byte("analytics-cred-" + suffix), Data: "{}", CreatedAt: now,
		}
		if err := gdb.Create(cred).Error; err != nil {
			t.Fatalf("credential: %v", err)
		}
	}
	identities := []*domain.Identity{
		{ID: "ida1", TenantID: tenantID, UserID: "ua1", Provider: "oidc", ExternalID: "oidc-a1", Metadata: "{}"},
		{ID: "ida2", TenantID: tenantID, UserID: "ua2", Provider: "oidc", ExternalID: "oidc-a2", Metadata: "{}"},
		{ID: "ida3", TenantID: tenantID, UserID: "ua3", Provider: "wechat", ExternalID: "wx-a3", Metadata: "{}"},
	}
	for _, identity := range identities {
		if err := gdb.Create(identity).Error; err != nil {
			t.Fatalf("identity: %v", err)
		}
	}
	tokens := []*domain.SCIMToken{
		{ID: "scimt_ana_1", TenantID: tenantID, Name: "active", TokenHash: "hash_ana_1", CreatedAt: now},
		{ID: "scimt_ana_2", TenantID: tenantID, Name: "revoked", TokenHash: "hash_ana_2", CreatedAt: now, RevokedAt: &now},
	}
	for _, token := range tokens {
		if err := gdb.Create(token).Error; err != nil {
			t.Fatalf("token: %v", err)
		}
	}
	auditLogs := []*domain.AuditLog{
		{EventID: "evt_ana_1", TenantID: tenantID, Sequence: 1, ActorID: "ua1", Action: "login", Metadata: `{"outcome":"success"}`, CreatedAt: now},
		{EventID: "evt_ana_2", TenantID: tenantID, Sequence: 2, ActorID: "ua2", Action: "login", Metadata: `{"outcome":"failure"}`, CreatedAt: now},
		{EventID: "evt_ana_3", TenantID: tenantID, Sequence: 3, ActorID: "ua1", Action: "user.create", Metadata: `{"outcome":"success"}`, CreatedAt: now},
		{EventID: "evt_ana_4", TenantID: tenantID, Sequence: 4, Action: "login", Metadata: `{"outcome":"success"}`, CreatedAt: now.AddDate(0, 0, -2)},
	}
	for _, log := range auditLogs {
		if err := gdb.Create(log).Error; err != nil {
			t.Fatalf("audit: %v", err)
		}
	}

	repo := repository.NewGormAnalyticsRepository(db.New(gdb))
	ctx := domain.WithTenant(context.Background(), tenantID)
	overview, err := repo.Overview(ctx, 7)
	if err != nil {
		t.Fatal(err)
	}
	if overview.Users.Total != 3 || overview.Users.Active != 2 || overview.Users.MFAEnabled != 1 || overview.Users.PasskeyUsers != 2 {
		t.Fatalf("users = %+v", overview.Users)
	}
	if overview.Identity.ByProvider["oidc"] != 2 || overview.Identity.ByProvider["wechat"] != 1 || overview.Identity.SCIMTokensActive != 1 {
		t.Fatalf("identity = %+v", overview.Identity)
	}
	if overview.Audit.Total != 4 || overview.Audit.Success != 3 || overview.Audit.Failure != 1 ||
		overview.Audit.LoginSuccess != 2 || overview.Audit.LoginFailure != 1 {
		t.Fatalf("audit = %+v", overview.Audit)
	}
	if len(overview.Trends) != 2 || overview.TopActions[0].Action != "login" || overview.TopActions[0].Count != 3 {
		t.Fatalf("trends = %+v, top = %+v", overview.Trends, overview.TopActions)
	}

	otherCtx := domain.WithTenant(context.Background(), "t_analytics_missing")
	other, err := repo.Overview(otherCtx, 7)
	if err != nil || other.Users.Total != 0 || other.Audit.Total != 0 {
		t.Fatalf("cross-tenant overview = %+v, err = %v", other, err)
	}
}
