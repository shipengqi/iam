package repository_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

func strPtr(s string) *string { return &s }

// 同一份数据被两次读出后，先提交者成功、后提交者必须看到版本冲突，
// 且先提交者的内容不能被覆盖（证明「读出来再绝对写」会丢更新）。
func TestMemorySCIMGroupUpdateRejectsStaleWrite(t *testing.T) {
	ctx := tenantCtx()
	repo := repository.NewMemorySCIMGroupRepository()
	group := &domain.SCIMGroup{ID: "g1", TenantID: "t_lock", DisplayName: "base"}
	if err := repo.CreateWithMembers(ctx, group, nil); err != nil {
		t.Fatal(err)
	}
	stale, err := repo.GetByID(ctx, "g1")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := repo.GetByID(ctx, "g1")
	if err != nil {
		t.Fatal(err)
	}
	fresh.DisplayName = "winner"
	if err := repo.UpdateWithMembers(ctx, fresh, nil); err != nil {
		t.Fatalf("first writer must succeed: %v", err)
	}
	stale.DisplayName = "loser"
	if err := repo.UpdateWithMembers(ctx, stale, nil); !errors.Is(err, repository.ErrVersionConflict) {
		t.Fatalf("stale writer must be rejected with version conflict, got %v", err)
	}
	stored, err := repo.GetByID(ctx, "g1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.DisplayName != "winner" || stored.Version != 2 {
		t.Fatalf("stored = %+v (lost update)", stored)
	}
}

// TestMemorySCIMGroupDeleteVersionRejectsStaleDelete 守护 ADMIN-19：
// 条件删除只在读到的版本仍成立时命中，否则返回冲突且不删除。
func TestMemorySCIMGroupDeleteVersionRejectsStaleDelete(t *testing.T) {
	ctx := tenantCtx()
	repo := repository.NewMemorySCIMGroupRepository()
	group := &domain.SCIMGroup{ID: "g_del", TenantID: "t_lock", DisplayName: "base"}
	if err := repo.CreateWithMembers(ctx, group, nil); err != nil {
		t.Fatal(err)
	}

	stale, err := repo.GetByID(ctx, "g_del")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := repo.GetByID(ctx, "g_del")
	if err != nil {
		t.Fatal(err)
	}
	// 另一名管理员先用读到的版本更新成功，代次因此推进。
	fresh.DisplayName = "winner"
	if err := repo.UpdateWithMembers(ctx, fresh, nil); err != nil {
		t.Fatal(err)
	}

	if err := repo.DeleteVersion(ctx, "g_del", stale.Version); !errors.Is(err, repository.ErrVersionConflict) {
		t.Fatalf("stale delete err = %v, want version conflict", err)
	}
	if _, err := repo.GetByID(ctx, "g_del"); err != nil {
		t.Fatalf("stale delete must not remove the group: %v", err)
	}

	current, err := repo.GetByID(ctx, "g_del")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.DeleteVersion(ctx, "g_del", current.Version); err != nil {
		t.Fatalf("current-version delete failed: %v", err)
	}
	if _, err := repo.GetByID(ctx, "g_del"); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("group still readable after delete: %v", err)
	}
}

func TestMemorySCIMUserExtSaveUpsertsAttributes(t *testing.T) {
	ctx := tenantCtx()
	repo := repository.NewMemorySCIMUserExtRepository()
	ext := &domain.SCIMUserExt{TenantID: "t_lock", UserID: "u1"}
	if err := repo.Save(ctx, ext); err != nil {
		t.Fatal(err)
	}
	fresh, _ := repo.GetByUserID(ctx, "u1")
	fresh.ExternalID = strPtr("ext-1")
	if err := repo.Save(ctx, fresh); err != nil {
		t.Fatalf("second save must succeed: %v", err)
	}
	stored, err := repo.GetByUserID(ctx, "u1")
	if err != nil || stored.ExternalID == nil || *stored.ExternalID != "ext-1" {
		t.Fatalf("stored = %+v, err = %v", stored, err)
	}
	// 软删后重建须恢复同一行（GORM 侧靠 Unscoped().Updates 实现）。
	if err := repo.Delete(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	restored := &domain.SCIMUserExt{TenantID: "t_lock", UserID: "u1", ExternalID: strPtr("ext-2")}
	if err := repo.Save(ctx, restored); err != nil {
		t.Fatalf("restore soft-deleted ext: %v", err)
	}
	stored, err = repo.GetByUserID(ctx, "u1")
	if err != nil || stored.DeletedAt.Valid || *stored.ExternalID != "ext-2" {
		t.Fatalf("restored = %+v, err = %v", stored, err)
	}
}

// 并发写入下只有一个 CAS 能命中：把实现改回「读出来 +1 再绝对写」时本用例会红。
func TestMemorySCIMGroupConcurrentWritersOnlyOneWins(t *testing.T) {
	ctx := tenantCtx()
	repo := repository.NewMemorySCIMGroupRepository()
	group := &domain.SCIMGroup{ID: "g_race", TenantID: "t_lock", DisplayName: "base"}
	if err := repo.CreateWithMembers(ctx, group, nil); err != nil {
		t.Fatal(err)
	}

	const writers = 8
	start := make(chan struct{})
	var ready, wg sync.WaitGroup
	ready.Add(writers)
	results := make([]error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			read, err := repo.GetByID(ctx, "g_race")
			if err != nil {
				results[i] = err
				ready.Done()
				return
			}
			read.DisplayName = fmt.Sprintf("writer-%d", i)
			ready.Done()
			<-start // 所有写者都已持有同一个旧版本后才放行
			results[i] = repo.UpdateWithMembers(ctx, read, nil)
		}(i)
	}
	ready.Wait()
	close(start)
	wg.Wait()

	success, conflicts := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, repository.ErrVersionConflict):
			conflicts++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if success != 1 || conflicts != writers-1 {
		t.Fatalf("success=%d conflicts=%d, want 1/%d", success, conflicts, writers-1)
	}
	stored, err := repo.GetByID(ctx, "g_race")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Version != 2 {
		t.Fatalf("version = %d, want 2 (each lost update would have bumped it)", stored.Version)
	}
}

// 真库验证：GORM 的 CAS 在并发下只允许一个写入者提交。
// 需要 TEST_PG_DSN；未设置时跳过，与仓库内其它集成测试一致。
func TestGormSCIMGroupConcurrentUpdateIntegration(t *testing.T) {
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
	// t.Cleanup 是 LIFO：后注册的数据清理先执行，连接最后关闭。
	t.Cleanup(func() { _ = sqlDB.Close() })
	if !gdb.Migrator().HasTable(&domain.SCIMGroup{}) || !gdb.Migrator().HasTable(&domain.Tenant{}) {
		t.Skip("test database is missing scim_groups/tenants tables; run migrations first")
	}

	const (
		tenantPrefix = "t_lock_it_"
		groupPrefix  = "g_lock_it_"
	)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantID := tenantPrefix + suffix
	groupID := groupPrefix + suffix
	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{ID: tenantID, Code: tenantID, Name: "lock integration",
		Status: "active", StorageMode: "shared", AuthPolicy: "{}", PasswordPolicy: "{}",
		LoginPolicy: "{}", PolicyVersion: 1, CreatedAt: now, UpdatedAt: now}).Error; err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	ctx := domain.WithTenant(context.Background(), tenantID)
	repo := repository.NewGormSCIMGroupRepository(db.New(gdb))
	group := &domain.SCIMGroup{ID: groupID, TenantID: tenantID, DisplayName: "base"}
	if err := repo.CreateWithMembers(ctx, group, nil); err != nil {
		t.Fatalf("create group: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec(`DELETE FROM scim_groups WHERE id = ?`, groupID).Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	})

	read, err := repo.GetByID(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	writers := []*domain.SCIMGroup{}
	for i := 0; i < 4; i++ {
		clone := *read
		clone.DisplayName = fmt.Sprintf("writer-%d", i)
		writers = append(writers, &clone)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]error, len(writers))
	for i, w := range writers {
		wg.Add(1)
		go func(i int, w *domain.SCIMGroup) {
			defer wg.Done()
			<-start
			results[i] = repo.UpdateWithMembers(ctx, w, nil)
		}(i, w)
	}
	close(start)
	wg.Wait()

	success, conflicts := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			success++
		case errors.Is(err, repository.ErrVersionConflict):
			conflicts++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if success != 1 || conflicts != len(writers)-1 {
		t.Fatalf("success=%d conflicts=%d, want 1/%d", success, conflicts, len(writers)-1)
	}
	stored, err := repo.GetByID(ctx, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Version != read.Version+1 {
		t.Fatalf("version = %d, want %d", stored.Version, read.Version+1)
	}
}

// 真库验证 SCIM UserExt 退化为纯属性存储：首次懒建、重复 Save 是 upsert，
// 软删后重建恢复同一行；版本由 users.version 统一持有。
func TestGormSCIMUserExtSaveIntegration(t *testing.T) {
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
	if !gdb.Migrator().HasTable(&domain.SCIMUserExt{}) {
		t.Skip("test database is missing scim_user_ext; run migrations first")
	}

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenantID := "t_ext_it_" + suffix
	userID := "u_ext_it_" + suffix
	now := time.Now().UTC()
	if err := gdb.Create(&domain.Tenant{ID: tenantID, Code: tenantID, Name: "ext integration",
		Status: "active", StorageMode: "shared", AuthPolicy: "{}", PasswordPolicy: "{}",
		LoginPolicy: "{}", PolicyVersion: 1, CreatedAt: now, UpdatedAt: now}).Error; err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if err := gdb.Exec(
		`INSERT INTO users (id, tenant_id, username, password_hash, status, created_at, updated_at)
		 VALUES (?, ?, ?, 'x', 'active', ?, ?)`,
		userID, tenantID, userID, now, now,
	).Error; err != nil {
		t.Fatalf("seed user: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec(`DELETE FROM scim_user_ext WHERE user_id = ?`, userID).Error
		_ = gdb.Exec(`DELETE FROM users WHERE id = ?`, userID).Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	})

	ctx := domain.WithTenant(context.Background(), tenantID)
	repo := repository.NewGormSCIMUserExtRepository(db.New(gdb))
	// 首次懒建：历史用户没有 ext 行。
	if err := repo.Save(ctx, &domain.SCIMUserExt{TenantID: tenantID, UserID: userID}); err != nil {
		t.Fatalf("lazy create must succeed: %v", err)
	}
	stored, err := repo.GetByUserID(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.ExternalID != nil {
		t.Fatalf("created ext must have no external_id: %+v", stored)
	}
	stored.ExternalID = strPtr("ext-1")
	if err := repo.Save(ctx, stored); err != nil {
		t.Fatalf("upsert must succeed: %v", err)
	}
	stored, err = repo.GetByUserID(ctx, userID)
	if err != nil || stored.ExternalID == nil || *stored.ExternalID != "ext-1" {
		t.Fatalf("upsert result = %+v, err = %v", stored, err)
	}
	// 软删后重建须恢复同一行，不能撞主键。
	if err := repo.Delete(ctx, userID); err != nil {
		t.Fatalf("delete ext: %v", err)
	}
	restored := &domain.SCIMUserExt{TenantID: tenantID, UserID: userID, ExternalID: strPtr("ext-2")}
	if err := repo.Save(ctx, restored); err != nil {
		t.Fatalf("restore soft-deleted ext: %v", err)
	}
	stored, err = repo.GetByUserID(ctx, userID)
	if err != nil || stored.DeletedAt.Valid || stored.ExternalID == nil || *stored.ExternalID != "ext-2" {
		t.Fatalf("restored = %+v, err = %v", stored, err)
	}
}
