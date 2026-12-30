package sso_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type r21QueryCounter struct {
	mu    sync.Mutex
	count int
}

func (l *r21QueryCounter) LogMode(logger.LogLevel) logger.Interface { return l }
func (l *r21QueryCounter) Info(context.Context, string, ...any)     {}
func (l *r21QueryCounter) Warn(context.Context, string, ...any)     {}
func (l *r21QueryCounter) Error(context.Context, string, ...any)    {}
func (l *r21QueryCounter) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	fc()
	l.mu.Lock()
	l.count++
	l.mu.Unlock()
}
func (l *r21QueryCounter) reset() {
	l.mu.Lock()
	l.count = 0
	l.mu.Unlock()
}
func (l *r21QueryCounter) queries() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

func openR21DB(t testing.TB) *gorm.DB {
	t.Helper()
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	dsn := os.Getenv("TEST_PG_DSN")
	if driver == "mysql" {
		dsn = os.Getenv("TEST_MYSQL_DSN")
	}
	if dsn == "" {
		t.Skip("TEST_PG_DSN / TEST_MYSQL_DSN not set")
	}
	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatalf("resolve sql.DB: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	return gdb
}

func seedR21Fixture(t testing.TB, gdb *gorm.DB) (tenantID, userID string, version int64) {
	t.Helper()
	suffix := fmt.Sprint(time.Now().UnixNano())
	tenantID = "r21_" + suffix
	userID = "u_r21_" + suffix
	version = 2
	now := time.Now().UTC()
	tenant := domain.Tenant{
		ID: tenantID, Code: tenantID, Name: "R21 fixture",
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}",
	}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatalf("create tenant fixture: %v", err)
	}
	user := domain.User{
		ID: userID, TenantID: tenantID, Username: userID,
		PasswordHash: "test-password-hash", Status: domain.AccountActive,
		CredentialVersion: version, CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(&user).Error; err != nil {
		t.Fatalf("create user fixture: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM users WHERE tenant_id = ?", tenantID).Error
		_ = gdb.Exec("DELETE FROM tenants WHERE id = ?", tenantID).Error
	})
	return tenantID, userID, version
}

func seedR21Sessions(t testing.TB, base *sso.MemoryStore, tenantID, userID string, currentVersion int64, current, stale int) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < stale; i++ {
		if _, err := base.Create(domain.WithCredentialVersion(ctx, currentVersion-1), tenantID, userID, time.Hour); err != nil {
			t.Fatalf("create stale session: %v", err)
		}
	}
	for i := 0; i < current; i++ {
		if _, err := base.Create(domain.WithCredentialVersion(ctx, currentVersion), tenantID, userID, time.Hour); err != nil {
			t.Fatalf("create current session: %v", err)
		}
	}
}

// R21：真实数据库下，列出同一账号的 N 条会话只允许读取一次权威账号状态，
// 并保持停用、存储故障与跨租户 fail-closed。
func TestR21VersionedStoreListByUserSingleAccountQuery(t *testing.T) {
	gdb := openR21DB(t)
	counter := &r21QueryCounter{}
	gdb.Logger = counter
	tenantID, userID, version := seedR21Fixture(t, gdb)

	base := sso.NewMemoryStore()
	seedR21Sessions(t, base, tenantID, userID, version, 7, 3)
	versioned := sso.NewVersionedStore(base, credentialstate.New(db.New(gdb)))
	ctx := domain.WithTenant(context.Background(), tenantID)

	counter.reset()
	listed, err := versioned.ListByUser(ctx, tenantID, userID)
	if err != nil {
		t.Fatalf("ListByUser: %v", err)
	}
	if len(listed) != 7 {
		t.Fatalf("ListByUser returned %d sessions, want 7 current-generation sessions", len(listed))
	}
	if got := counter.queries(); got != 1 {
		t.Fatalf("ListByUser issued %d SQL queries for 10 sessions, want 1", got)
	}

	// 存储故障不能伪装成「没有会话」。
	const failCallback = "r21:fail-query"
	if err := gdb.Callback().Query().Before("gorm:query").Register(failCallback, func(tx *gorm.DB) {
		tx.AddError(errors.New("injected database fault"))
	}); err != nil {
		t.Fatalf("register fault callback: %v", err)
	}
	_, err = versioned.ListByUser(ctx, tenantID, userID)
	if removeErr := gdb.Callback().Query().Remove(failCallback); removeErr != nil {
		t.Fatalf("remove fault callback: %v", removeErr)
	}
	if err == nil || errors.Is(err, sso.ErrNoSession) {
		t.Fatalf("storage failure ListByUser = %v, want raw error", err)
	}

	// 跨租户绑定错误必须 fail-closed。
	otherCtx := domain.WithTenant(context.Background(), tenantID+"_other")
	if _, err := versioned.ListByUser(otherCtx, tenantID, userID); !errors.Is(err, db.ErrTenantMismatch) {
		t.Fatalf("cross-tenant ListByUser = %v, want ErrTenantMismatch", err)
	}

	// 账号停用后列表不展示任何会话，但只读取一次权威状态。
	if err := gdb.Model(&domain.User{}).Where("id = ?", userID).Update("status", domain.AccountSuspended).Error; err != nil {
		t.Fatalf("disable user: %v", err)
	}
	counter.reset()
	listed, err = versioned.ListByUser(ctx, tenantID, userID)
	if err != nil || len(listed) != 0 {
		t.Fatalf("disabled ListByUser = (%d, %v), want (0, nil)", len(listed), err)
	}
	if got := counter.queries(); got != 1 {
		t.Fatalf("disabled ListByUser issued %d SQL queries, want 1", got)
	}
}

// R21 真库基准入口：显式设置 R21_PERF_TEST=1 与 TEST_PG_DSN（或
// TEST_MYSQL_DSN）。记录多条会话下单次 ListByUser 的 SQL 数与 p95/p99。
func TestR21ListByUserPerf(t *testing.T) {
	if os.Getenv("R21_PERF_TEST") != "1" {
		t.Skip("R21_PERF_TEST not set")
	}
	sessions := 20
	if raw := os.Getenv("R21_PERF_SESSIONS"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			sessions = parsed
		}
	}
	iters := 100
	if raw := os.Getenv("R21_PERF_ITERS"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			iters = parsed
		}
	}

	gdb := openR21DB(t)
	counter := &r21QueryCounter{}
	gdb.Logger = counter
	tenantID, userID, version := seedR21Fixture(t, gdb)
	base := sso.NewMemoryStore()
	seedR21Sessions(t, base, tenantID, userID, version, sessions-2, 2)
	versioned := sso.NewVersionedStore(base, credentialstate.New(db.New(gdb)))
	ctx := domain.WithTenant(context.Background(), tenantID)

	// 预热一次，避免把首次连接/缓存成本算进分位数。
	if _, err := versioned.ListByUser(ctx, tenantID, userID); err != nil {
		t.Fatalf("warmup ListByUser: %v", err)
	}
	durations := make([]time.Duration, 0, iters)
	counter.reset()
	for i := 0; i < iters; i++ {
		start := time.Now()
		listed, err := versioned.ListByUser(ctx, tenantID, userID)
		if err != nil {
			t.Fatalf("ListByUser: %v", err)
		}
		durations = append(durations, time.Since(start))
		if len(listed) != sessions-2 {
			t.Fatalf("ListByUser returned %d sessions, want %d", len(listed), sessions-2)
		}
	}
	totalQueries := counter.queries()
	if totalQueries != iters {
		t.Fatalf("ListByUser issued %d SQL queries across %d calls, want %d", totalQueries, iters, iters)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	percentile := func(p int) time.Duration {
		idx := (len(durations)*p)/100 - 1
		if idx < 0 {
			idx = 0
		}
		return durations[idx]
	}
	t.Logf("sessions=%d iters=%d sqlQueriesPerCall=1 p95=%s p99=%s", sessions, iters, percentile(95), percentile(99))
}
