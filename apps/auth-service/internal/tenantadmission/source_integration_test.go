package tenantadmission_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// TestGormTenantSourceLifecycle 用真实 PostgreSQL 验证生产 ConfigSource 能读到
// 生命周期状态，并在软删除后立即给出权威拒绝，不依赖缓存 TTL 或 MQ。
func TestGormTenantSourceLifecycle(t *testing.T) {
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
	t.Cleanup(func() { _ = sqlDB.Close() })

	tenantID := fmt.Sprintf("t-a2-lifecycle-%d", time.Now().UnixNano())
	tenant := &domain.Tenant{
		ID: tenantID, Code: tenantID, Name: "A2 Lifecycle", Status: "active",
		Region: "cn-north-1", StorageMode: "shared", PolicyVersion: 1,
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}",
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
	if err := gdb.Create(tenant).Error; err != nil {
		t.Fatalf("create tenant fixture: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Unscoped().Where("id = ?", tenantID).Delete(&domain.Tenant{}).Error
	})

	ctx := context.Background()
	store := db.New(gdb)
	source := tenantadmission.NewGormTenantSource(store)
	svc := tenantadmission.NewService(source, "cn-north-1", time.Hour)

	snap, err := source.Load(ctx, tenantID)
	if err != nil || snap.Status != "active" {
		t.Fatalf("active tenant snapshot = %+v, err = %v", snap, err)
	}
	if _, err := svc.Admit(ctx, tenantID); err != nil {
		t.Fatalf("active tenant admit: %v", err)
	}

	// 状态变更必须递增版本（由 admin TenantService 保证），这里直接更新夹具模拟
	// 已提交的权威状态，验证 Service 在缓存新鲜时也能立即重载并拒绝。
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tenantID).
		Updates(map[string]any{"status": "suspended", "policy_version": 2}).Error; err != nil {
		t.Fatalf("suspend fixture: %v", err)
	}
	snap, err = source.Load(ctx, tenantID)
	if err != nil || snap.Status != "suspended" {
		t.Fatalf("suspended tenant snapshot = %+v, err = %v", snap, err)
	}
	adm, err := svc.Admit(ctx, tenantID)
	if adm != nil || !tenantadmission.IsTenantDisabled(err) {
		t.Fatalf("suspended tenant must be denied: %+v %v", adm, err)
	}

	if err := gdb.Where("id = ?", tenantID).Delete(&domain.Tenant{}).Error; err != nil {
		t.Fatalf("soft delete fixture: %v", err)
	}
	if _, err := source.Load(ctx, tenantID); !errors.Is(err, tenantadmission.ErrTenantDeleted) {
		t.Fatalf("deleted tenant Load error = %v, want ErrTenantDeleted", err)
	}
	if _, err := source.LoadVersion(ctx, tenantID); !errors.Is(err, tenantadmission.ErrTenantDeleted) {
		t.Fatalf("deleted tenant LoadVersion error = %v, want ErrTenantDeleted", err)
	}
	adm, err = svc.Admit(ctx, tenantID)
	if adm != nil || !tenantadmission.IsTenantDeleted(err) {
		t.Fatalf("deleted tenant must be denied: %+v %v", adm, err)
	}
}
