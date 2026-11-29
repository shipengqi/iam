package db_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// 真实 Postgres 验证 Query seam 的跨租户隔离与 JOIN 表限定。
// TEST_PG_DSN 未设置时跳过；沿用与其他集成测试一致的环境变量约定。
const (
	itTenantA = "t_query_it_a"
	itTenantB = "t_query_it_b"
)

func openITStore(t *testing.T) (*db.Store, func()) {
	t.Helper()
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	gdb, err := db.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatalf("sql db: %v", err)
	}
	// cleanup 必须在连接关闭前执行：t.Cleanup 晚于 defer closeDB，会导致清理失败。
	cleanup := func() {
		_ = gdb.Exec("DELETE FROM users WHERE tenant_id IN (?, ?)", itTenantA, itTenantB).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id IN (?, ?)", itTenantA, itTenantB).Error
	}
	cleanup()
	return db.New(gdb), func() {
		cleanup()
		_ = sqlDB.Close()
	}
}

func seedTenants(t *testing.T, store *db.Store) {
	t.Helper()
	spec, err := db.System("integration-seed")
	if err != nil {
		t.Fatalf("system spec: %v", err)
	}
	gdb, err := store.Query(context.Background(), spec)
	if err != nil {
		t.Fatalf("system query: %v", err)
	}
	now := time.Now().UTC()
	authJSON, pwJSON, loginJSON, err := domain.DefaultTenantConfig().ToJSON()
	if err != nil {
		t.Fatalf("config json: %v", err)
	}
	for _, id := range []string{itTenantA, itTenantB} {
		tenant := &domain.Tenant{
			ID: id, Code: id, Name: id, Status: "active",
			AuthPolicy: authJSON, PasswordPolicy: pwJSON, LoginPolicy: loginJSON,
			PolicyVersion: 1, CreatedAt: now, UpdatedAt: now,
		}
		if err := gdb.Create(tenant).Error; err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	if err := gdb.Exec(
		"INSERT INTO users (id, tenant_id, password_hash, username, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
		"u_query_it_a", itTenantA, "hash", "alice", now, now,
	).Error; err != nil {
		t.Fatalf("seed user A: %v", err)
	}
	if err := gdb.Exec(
		"INSERT INTO users (id, tenant_id, password_hash, username, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
		"u_query_it_b", itTenantB, "hash", "bob", now, now,
	).Error; err != nil {
		t.Fatalf("seed user B: %v", err)
	}
}

// TestQueryCrossTenantIsolationRealPG 验证两个租户经 Query seam 查询互不越界。
func TestQueryCrossTenantIsolationRealPG(t *testing.T) {
	store, closeDB := openITStore(t)
	defer closeDB()
	seedTenants(t, store)

	countFor := func(tenantID string) int64 {
		t.Helper()
		ctx := domain.WithTenant(context.Background(), tenantID)
		spec, err := db.Tenant(ctx)
		if err != nil {
			t.Fatalf("tenant spec %s: %v", tenantID, err)
		}
		tx, err := store.Query(context.Background(), spec)
		if err != nil {
			t.Fatalf("query %s: %v", tenantID, err)
		}
		var n int64
		if err := tx.Model(&domain.User{}).Count(&n).Error; err != nil {
			t.Fatalf("count %s: %v", tenantID, err)
		}
		return n
	}

	if got := countFor(itTenantA); got != 1 {
		t.Fatalf("tenant A 应只见自己的 1 个用户, got %d", got)
	}
	if got := countFor(itTenantB); got != 1 {
		t.Fatalf("tenant B 应只见自己的 1 个用户, got %d", got)
	}
}

// TestQueryTenantOfJoinRealPG 验证 JOIN 场景的表限定条件消除歧义（HANDOFF §292 的真实故障场景）。
func TestQueryTenantOfJoinRealPG(t *testing.T) {
	store, closeDB := openITStore(t)
	defer closeDB()
	seedTenants(t, store)

	ctx := domain.WithTenant(context.Background(), itTenantA)
	spec, err := db.TenantOf(ctx, "users")
	if err != nil {
		t.Fatalf("tenant spec: %v", err)
	}
	tx, err := store.Query(context.Background(), spec)
	if err != nil {
		t.Fatalf("query: %v", err)
	}

	// JOIN tenants 与 users，两边都有 tenant_id 列；若限定条件未加表名前缀会触发 ambiguity。
	var names []string
	err = tx.Table("users").
		Joins("JOIN tenants ON tenants.id = users.tenant_id").
		Where("tenants.status = ?", "active").
		Pluck("users.username", &names).Error
	if err != nil {
		t.Fatalf("JOIN with qualified tenant filter should succeed: %v", err)
	}
	if len(names) != 1 || names[0] != "alice" {
		t.Fatalf("JOIN 应只返回租户 A 的用户, got %v", names)
	}
}

// TestQueryNoContextFailClosedRealPG 验证无租户上下文时查询 fail-closed（不返回无条件全表）。
func TestQueryNoContextFailClosedRealPG(t *testing.T) {
	store, closeDB := openITStore(t)
	defer closeDB()
	seedTenants(t, store)

	spec, err := db.Tenant(context.Background())
	if err == nil {
		t.Fatal("无租户上下文应 fail-closed")
	}
	if _, err := store.Query(context.Background(), spec); err == nil {
		t.Fatal("零值 spec 经 Query 应被拒绝")
	}
}
