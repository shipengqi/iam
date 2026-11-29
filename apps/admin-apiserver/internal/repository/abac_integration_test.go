package repository_test

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

func TestABACPolicyRepositoryIntegration(t *testing.T) {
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
	if !gdb.Migrator().HasTable(&domain.ABACPolicy{}) {
		t.Fatal("test database has no abac_policies table; run migrations 000001~000008 first")
	}
	ctx := domain.WithTenant(context.Background(), "t_abac_int")
	var tenantCount int64
	_ = gdb.Model(&domain.Tenant{}).Where("id = ?", "t_abac_int").Count(&tenantCount).Error
	if tenantCount == 0 {
		now := time.Now().UTC()
		if err := gdb.Create(&domain.Tenant{
			ID: "t_abac_int", Code: "abac-int", Name: "ABAC Integration", Status: "active",
			AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
			CreatedAt: now, UpdatedAt: now,
		}).Error; err != nil {
			t.Fatalf("create tenant: %v", err)
		}
	}
	// ABACPolicy 是 gorm.DeletedAt 软删；清理必须 Unscoped 物理删，否则重复跑
	// 集成测试时固定 ID abacp_int 会被幽灵行占用而撞主键。
	_ = gdb.Unscoped().Where("tenant_id = ?", "t_abac_int").Delete(&domain.ABACPolicy{}).Error
	defer func() { _ = gdb.Unscoped().Where("tenant_id = ?", "t_abac_int").Delete(&domain.ABACPolicy{}).Error }()

	repo := repository.NewGormABACPolicyStore(db.New(gdb))
	now := time.Now().UTC()
	policy := &domain.ABACPolicy{
		ID: "abacp_int", TenantID: "t_abac_int", Name: "owner", Effect: "allow",
		Resource: "/api/v1/orders/*", Action: "get",
		ConditionJSON: `{"attr":"resource.owner_id","op":"eq","value":"${user.id}"}`,
		Priority:      5, Enabled: true, CreatedAt: now, UpdatedAt: now,
	}
	if err := repo.Create(ctx, policy); err != nil {
		t.Fatalf("create: %v", err)
	}
	got, err := repo.GetByID(ctx, policy.ID)
	if err != nil || got.Name != "owner" {
		t.Fatalf("get: %+v, err = %v", got, err)
	}
	// JSONB 会重排键，按结构比较而非字符串。
	var wantCond, gotCond map[string]any
	_ = json.Unmarshal([]byte(policy.ConditionJSON), &wantCond)
	_ = json.Unmarshal([]byte(got.ConditionJSON), &gotCond)
	if !reflect.DeepEqual(wantCond, gotCond) {
		t.Fatalf("condition roundtrip: want %v, got %v", wantCond, gotCond)
	}
	loaded, err := repo.LoadABACPolicies(ctx, "t_abac_int")
	if err != nil || len(loaded) != 1 || loaded[0].Effect != "allow" || loaded[0].Conditions["attr"] != "resource.owner_id" {
		t.Fatalf("load: %+v, err = %v", loaded, err)
	}
	otherCtx := domain.WithTenant(context.Background(), "t_abac_other")
	other, err := repo.LoadABACPolicies(otherCtx, "t_abac_other")
	if err != nil || len(other) != 0 {
		t.Fatalf("cross-tenant load: %+v, err = %v", other, err)
	}

	got.Effect = "deny"
	got.Priority = 9
	got.Enabled = false
	if err := repo.Update(ctx, got); err != nil {
		t.Fatalf("update: %v", err)
	}
	loaded, err = repo.LoadABACPolicies(ctx, "t_abac_int")
	if err != nil || len(loaded) != 0 {
		t.Fatalf("disabled policy should not load: %+v, err = %v", loaded, err)
	}
	if err := repo.Delete(ctx, policy.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := repo.GetByID(ctx, policy.ID); err != repository.ErrNotFound {
		t.Fatalf("deleted policy get = %v", err)
	}
}
