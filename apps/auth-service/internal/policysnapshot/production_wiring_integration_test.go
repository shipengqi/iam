package policysnapshot_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mq"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

// countingPolicyStore 包住生产 GormSource，统计下层真实加载次数，
// 用于证明 TTL 过期、显式失效、定时对账与 MQ 回调都重新加载了策略。
type countingPolicyStore struct {
	inner *policysnapshot.GormSource
	loads int
}

func (c *countingPolicyStore) LoadPolicies(ctx context.Context, tenantID string) ([]iamrbac.Policy, error) {
	c.loads++
	return c.inner.LoadPolicies(ctx, tenantID)
}

func (c *countingPolicyStore) LoadRoleBindings(ctx context.Context, tenantID string) ([]iamrbac.RoleBinding, error) {
	return c.inner.LoadRoleBindings(ctx, tenantID)
}

func (c *countingPolicyStore) LoadOrgPaths(ctx context.Context, tenantID string) (map[string]string, error) {
	return c.inner.LoadOrgPaths(ctx, tenantID)
}

func (c *countingPolicyStore) LoadRoleHierarchy(ctx context.Context, tenantID string) (*iamrbac.RoleHierarchy, error) {
	return c.inner.LoadRoleHierarchy(ctx, tenantID)
}

func (c *countingPolicyStore) LoadABACPolicies(ctx context.Context, tenantID string) ([]iamrbac.ABACPolicy, error) {
	return c.inner.LoadABACPolicies(ctx, tenantID)
}

func (c *countingPolicyStore) LoadVersion(ctx context.Context, tenantID string) (int64, error) {
	return c.inner.LoadVersion(ctx, tenantID)
}
func (c *countingPolicyStore) LoadSnapshot(ctx context.Context, tenantID string) (iamrbac.PolicyView, error) {
	c.loads++
	return c.inner.LoadSnapshot(ctx, tenantID)
}

// TestProductionWiringWarmupColdLoadAndReload 覆盖真实生产构造顺序：
// NewGormSource → NewWithStore → WarmUp(context.Background()) → RPC 冷加载/重载
// → 显式失效 → 定时对账 → MQ 回调。普通 viewer 角色夹具由本用例创建并清理，
// 不依赖 superadmin 绕过策略加载。
func TestProductionWiringWarmupColdLoadAndReload(t *testing.T) {
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	tenantID := os.Getenv("A1_TENANT_ID")
	if tenantID == "" {
		tenantID = "t-bootstrap"
	}

	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	// 清理函数按 LIFO 执行：先删夹具再关库，避免 "database is closed"。
	t.Cleanup(func() { _ = sqlDB.Close() })

	// 空库也能跑：A1_TENANT_ID 指向的租户不存在时自建，测试结束后删除；
	// 已存在的种子租户保持原样，不删除真实数据。
	var tenantCount int64
	if err := gdb.Model(&domain.Tenant{}).Where("id = ?", tenantID).Count(&tenantCount).Error; err != nil {
		t.Fatal(err)
	}
	if tenantCount == 0 {
		tenant := domain.Tenant{
			ID: tenantID, Code: tenantID, Name: "A1 production fixture",
			Status: domain.AccountActive, AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}",
		}
		if err := gdb.Create(&tenant).Error; err != nil {
			t.Fatalf("A1 tenant fixture: %v", err)
		}
		t.Cleanup(func() { _ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error })
	}

	stamp := fmt.Sprintf("%d", time.Now().UnixNano())
	viewerID := "u-a1-" + stamp
	bindingID := "rb-a1-" + stamp
	roleID := "r-a1-" + stamp
	permissionID := "p-a1-" + stamp
	viewerCode := "viewer-a1-" + stamp
	t.Cleanup(func() {
		for _, query := range []struct {
			sql string
			id  string
		}{{"DELETE FROM role_bindings WHERE id = ?", bindingID}, {"DELETE FROM role_permissions WHERE role_id = ?", roleID}, {"DELETE FROM roles WHERE id = ?", roleID}, {"DELETE FROM permissions WHERE id = ?", permissionID}, {"DELETE FROM users WHERE id = ?", viewerID}} {
			if err := gdb.Exec(query.sql, query.id).Error; err != nil {
				t.Error(err)
			}
		}
	})
	user := domain.User{ID: viewerID, TenantID: tenantID, Username: viewerID, PasswordHash: "a1-test-only", Status: "active"}
	role := domain.Role{ID: roleID, TenantID: tenantID, Code: viewerCode, Name: "A1 viewer", ScopeType: domain.ScopeTenant}
	// R-19 起策略资源来自 permissions.code 的语义坐标，不再是 HTTP 路径模板。
	permissionCode := viewerCode + ":read"
	permission := domain.Permission{ID: permissionID, TenantID: tenantID, Code: permissionCode, Resource: "user", Action: "read"}
	link := domain.RolePermission{TenantID: tenantID, RoleID: roleID, PermissionID: permissionID}
	binding := domain.RoleBinding{ID: bindingID, TenantID: tenantID, UserID: viewerID, RoleID: roleID, SourceType: domain.BindingTenant}
	for _, row := range []any{&user, &role, &permission, &link, &binding} {
		if err := gdb.Create(row).Error; err != nil {
			t.Fatalf("A1 production fixture: %v", err)
		}
	}

	store := db.New(gdb)
	source := policysnapshot.NewGormSource(store)
	counting := &countingPolicyStore{inner: source}
	snap := policysnapshot.NewWithStore(counting, 50*time.Millisecond)

	// 原始失败点：生产 context.Background() 下的启动预热。
	if err := snap.WarmUp(context.Background(), []string{tenantID}); err != nil {
		t.Fatalf("production warmup failed (A1 regression): %v", err)
	}
	if counting.loads == 0 {
		t.Fatal("warmup must load policies from real DB")
	}

	// 普通角色冷加载：角色与授权判定都来自真实策略夹具。
	roles, err := snap.RolesFor(context.Background(), tenantID, viewerID)
	if err != nil {
		t.Fatalf("roles cold load: %v", err)
	}
	if len(roles) != 1 || roles[0] != viewerCode {
		t.Fatalf("roles = %v, want [viewer]", roles)
	}
	allowed, err := snap.Check(context.Background(), tenantID, viewerID, "", permissionCode, "read", nil)
	if err != nil || !allowed {
		t.Fatalf("viewer semantic read = %v / %v, want allow", allowed, err)
	}
	allowed, err = snap.Check(context.Background(), tenantID, viewerID, "", permissionCode, "delete", nil)
	if err != nil || allowed {
		t.Fatalf("viewer semantic delete = %v / %v, want default deny", allowed, err)
	}

	// 冲突 context 必须拒绝，不能借声明 tenantID 读取其他租户。
	otherCtx := domain.WithTenant(context.Background(), "t-a1-other")
	if _, err := snap.RolesFor(otherCtx, tenantID, viewerID); err == nil || !isUnavailable(err) {
		t.Fatalf("conflicting context roles must fail closed, got %v", err)
	}

	// TTL 过期重载：无请求 context 的定时/后台路径同样能重载。
	before := counting.loads
	time.Sleep(80 * time.Millisecond)
	if _, err := snap.RolesFor(context.Background(), tenantID, viewerID); err != nil {
		t.Fatalf("reload after TTL: %v", err)
	}
	if counting.loads <= before {
		t.Fatalf("TTL reload did not hit store, loads=%d before=%d", counting.loads, before)
	}

	// 显式失效后下一次判定必须重新加载。
	snap.Invalidate(tenantID)
	before = counting.loads
	if _, err := snap.RolesFor(context.Background(), tenantID, viewerID); err != nil {
		t.Fatalf("reload after invalidate: %v", err)
	}
	if counting.loads <= before {
		t.Fatalf("invalidate reload did not hit store, loads=%d before=%d", counting.loads, before)
	}

	// 定时对账与 MQ 回调：使用新快照避免上面的短 TTL 干扰次数断言。
	longCounting := &countingPolicyStore{inner: source}
	longSnap := policysnapshot.NewWithStore(longCounting, time.Hour)
	versionSource := &stubVersionSource{version: 1}
	reconciler := policysnapshot.NewReconciler(longSnap, versionSource, time.Hour)
	if err := reconciler.RecordLoaded(context.Background(), []string{tenantID}); err != nil {
		t.Fatal(err)
	}
	versionSource.version = 2
	reloaded, err := reconciler.ReconcileOnce(context.Background())
	if err != nil || reloaded != 1 {
		t.Fatalf("reconcile = %d / %v, want 1 reload", reloaded, err)
	}
	payload, _ := json.Marshal(mq.PolicyChangedPayload{TenantID: tenantID, Version: 3, Reload: true})
	ev := mq.Event{Type: mq.EventPolicyChanged, TenantID: tenantID, Payload: payload}
	if err := reconciler.HandlePolicyEvent(context.Background(), ev); err != nil {
		t.Fatalf("MQ policy event reload: %v", err)
	}
	if longCounting.loads < 2 {
		t.Fatalf("reconcile + MQ must each load from DB, loads=%d", longCounting.loads)
	}
}
