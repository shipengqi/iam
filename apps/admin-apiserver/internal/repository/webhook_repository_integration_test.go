package repository_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/deliveryledger"
	"github.com/iam-platform/iam/packages/go/platform/secret"
)

// TestWebhookRepositoryIntegration 验证 CRUD 租户隔离、加密密钥可解密、投递记录查询。
func TestWebhookRepositoryIntegration(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	t.Setenv("IDP_ENCRYPTION_KEY", secret.DevKeyBase64)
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

	const tenantID = "t_webhook_repo_int"
	clean := func() {
		_ = gdb.Exec("DELETE FROM outbox_events WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM delivery_records WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM webhooks WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	}
	clean()
	defer clean()

	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{
		ID: tenantID, Code: "webhook-repo-int", Name: "Webhook Repo Integration", Status: "active",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("tenant: %v", err)
	}

	repo := repository.NewGormWebhookRepository(db.New(gdb))
	ctx := domain.WithTenant(context.Background(), tenantID)
	encrypted, err := secret.Encrypt("super-secret-value")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if encrypted == "super-secret-value" {
		t.Fatal("secret was not encrypted")
	}
	hook := &domain.Webhook{
		ID: "wh_int_1", TenantID: tenantID, URL: "https://hooks.example.com/iam",
		Events: `["*"]`, Secret: encrypted, Status: repository.WebhookStatusActive, CreatedAt: now,
	}
	if err := repo.Create(ctx, hook); err != nil {
		t.Fatalf("Create: %v", err)
	}
	got, err := repo.Get(ctx, hook.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	decrypted, err := secret.Decrypt(got.Secret)
	if err != nil || decrypted != "super-secret-value" {
		t.Fatalf("Decrypt = %q, %v", decrypted, err)
	}

	// 跨租户读取不到。
	otherCtx := domain.WithTenant(context.Background(), "t_webhook_repo_other")
	if _, err := repo.Get(otherCtx, hook.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("cross-tenant Get: %v", err)
	}

	got.Status = repository.WebhookStatusInactive
	if err := repo.Update(ctx, got); err != nil {
		t.Fatalf("Update: %v", err)
	}
	rows, err := repo.List(ctx)
	if err != nil || len(rows) != 1 || rows[0].Status != repository.WebhookStatusInactive {
		t.Fatalf("List = %+v, %v", rows, err)
	}

	// 投递记录：与 worker 一致——target 存 hookID，target_key 存摘要；同时验证
	// 成功记录的 NULL last_error 不会触发扫描错误。
	timeoutErr := "timeout"
	recordsSeed := []deliveryledger.DeliveryRecord{
		{
			ID: "del_int_1", TenantID: tenantID, EventID: "evt_int_1", Kind: "webhook",
			TargetKey: "sha256_of_webhook_id_url", Target: hook.ID, Status: "failed", Attempts: 2,
			NextAttemptAt: now, LastError: &timeoutErr, CreatedAt: now, UpdatedAt: now,
		},
		{
			ID: "del_int_2", TenantID: tenantID, EventID: "evt_int_2", Kind: "webhook",
			TargetKey: "sha256_of_webhook_id_url", Target: hook.ID, Status: "succeeded", Attempts: 1,
			NextAttemptAt: now, LastError: nil, CreatedAt: now.Add(time.Second), UpdatedAt: now.Add(time.Second),
		},
	}
	if err := gdb.Create(&recordsSeed).Error; err != nil {
		t.Fatalf("delivery record: %v", err)
	}
	records, err := repo.DeliveryRecords(ctx, hook.ID, 10)
	if err != nil || len(records) != 2 || records[0].LastError != nil || records[1].LastError == nil || *records[1].LastError != "timeout" {
		t.Fatalf("DeliveryRecords = %+v, %v", records, err)
	}

	if err := repo.Delete(ctx, hook.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := repo.Get(ctx, hook.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("Get after Delete: %v", err)
	}
}
