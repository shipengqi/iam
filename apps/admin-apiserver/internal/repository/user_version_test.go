package repository_test

import (
	"context"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func versionTestUser() *domain.User {
	return &domain.User{
		ID: "u_version_1", TenantID: "t_version_1", Username: "versionuser",
		Phone: "13900000001", Email: "version@example.com", PasswordHash: "dummy",
		DisplayName: "Original", Status: "active",
	}
}

func assertVersionConflict(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, repository.ErrVersionConflict) {
		t.Fatalf("stale update err = %v, want ErrVersionConflict", err)
	}
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.HTTPStatus != 409 {
		t.Fatalf("version conflict must map to 409, got %+v", apiErr)
	}
}

func TestMemoryUserRepositoryUpdateUsesVersionCAS(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_version_1")
	r := repository.NewMemoryUserRepository()
	u := versionTestUser()
	if err := r.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	if u.Version != 1 {
		t.Fatalf("create version = %d, want 1 (DB DEFAULT 1)", u.Version)
	}

	a, _ := r.GetByID(ctx, u.ID)
	b, _ := r.GetByID(ctx, u.ID) // 模拟两个请求读到同一版本
	a.DisplayName = "First"
	if err := r.Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	if a.Version != 2 {
		t.Fatalf("version after update = %d, want 2", a.Version)
	}

	b.DisplayName = "Second"
	assertVersionConflict(t, r.Update(ctx, b))
	got, err := r.GetByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DisplayName != "First" {
		t.Fatalf("stale write landed: %q", got.DisplayName)
	}

	got.DisplayName = "Third"
	if err := r.Update(ctx, got); err != nil {
		t.Fatalf("fresh version update: %v", err)
	}
	if got.Version != 3 {
		t.Fatalf("version = %d, want 3", got.Version)
	}
}

func TestMemoryUserRepositoryConcurrentUpdateOnlyOneWins(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_version_1")
	r := repository.NewMemoryUserRepository()
	u := versionTestUser()
	if err := r.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	base, _ := r.GetByID(ctx, u.ID)

	const n = 8
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			u := *base
			u.DisplayName = "writer"
			errs[i] = r.Update(ctx, &u)
		}(i)
	}
	wg.Wait()
	won, lost := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case errors.Is(err, repository.ErrVersionConflict):
			lost++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if won != 1 || lost != n-1 {
		t.Fatalf("concurrent updates: won=%d lost=%d, want 1/%d", won, lost, n-1)
	}
}

func TestGormUserRepositoryVersionCAS(t *testing.T) {
	driver := os.Getenv("TEST_DB_DRIVER")
	dsn := os.Getenv("TEST_PG_DSN")
	dialect := "postgres"
	if driver == "mysql" {
		dialect = "mysql"
		dsn = os.Getenv("TEST_MYSQL_DSN")
	} else if dsn == "" {
		dsn = os.Getenv("TEST_MYSQL_DSN")
		dialect = "mysql"
	}
	if dsn == "" {
		t.Skip("TEST_PG_DSN / TEST_MYSQL_DSN not set")
	}
	gdb, err := db.Open(dialect, dsn)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	if dialect == "mysql" {
		err = gdb.Exec("INSERT IGNORE INTO tenants (id, code, name, status, auth_policy, password_policy, login_policy, policy_version, created_at, updated_at) VALUES ('t_version_1','version-tenant','Version Tenant','active','{}','{}','{}',1,NOW(6),NOW(6))").Error
	} else {
		err = gdb.Exec("INSERT INTO tenants (id, code, name, status, auth_policy, password_policy, login_policy, policy_version, created_at, updated_at) VALUES ('t_version_1','version-tenant','Version Tenant','active','{}','{}','{}',1,now(),now()) ON CONFLICT (id) DO NOTHING").Error
	}
	if err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if err := gdb.Exec("DELETE FROM users WHERE id = ?", "u_version_1").Error; err != nil {
		t.Fatalf("clean user: %v", err)
	}
	defer gdb.Exec("DELETE FROM users WHERE id = ?", "u_version_1")

	ctx := domain.WithTenant(context.Background(), "t_version_1")
	repo := repository.NewGormUserRepository(db.New(gdb))
	u := versionTestUser()
	if err := repo.Create(ctx, u); err != nil {
		t.Fatalf("create: %v", err)
	}
	if u.Version != 1 {
		t.Fatalf("create version = %d, want 1 (DEFAULT 1)", u.Version)
	}
	a, err := repo.GetByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, err := repo.GetByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	a.DisplayName = "First"
	if err := repo.Update(ctx, a); err != nil {
		t.Fatalf("fresh update: %v", err)
	}
	if a.Version != 2 {
		t.Fatalf("version after update = %d, want 2", a.Version)
	}
	b.DisplayName = "Second"
	assertVersionConflict(t, repo.Update(ctx, b))
	got, err := repo.GetByID(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.DisplayName != "First" || got.Version != 2 {
		t.Fatalf("stale write landed or wrong version: %+v", got)
	}

	// 不存在 vs 陈旧版本必须区分：前者 404，后者 409。
	missing := versionTestUser()
	missing.ID = "u_version_missing"
	missing.Version = 1
	if err := repo.Update(ctx, missing); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("missing row err = %v, want ErrNotFound", err)
	}
}
