package scim

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm/logger"
)

type scimQueryCountLogger struct {
	mu    sync.Mutex
	count int
}

func (l *scimQueryCountLogger) LogMode(logger.LogLevel) logger.Interface { return l }
func (l *scimQueryCountLogger) Info(context.Context, string, ...any)     {}
func (l *scimQueryCountLogger) Warn(context.Context, string, ...any)     {}
func (l *scimQueryCountLogger) Error(context.Context, string, ...any)    {}
func (l *scimQueryCountLogger) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	fc()
	l.mu.Lock()
	l.count++
	l.mu.Unlock()
}
func (l *scimQueryCountLogger) reset() {
	l.mu.Lock()
	l.count = 0
	l.mu.Unlock()
}
func (l *scimQueryCountLogger) queries() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.count
}

// TestSCIMQueryPushdownPerformanceIntegration 是 5 万用户/组成员规模的压测入口：
// 需显式设置 SCIM_PERF_TEST=1 与 TEST_PG_DSN（或 E2E_DB_DSN）。它记录单次列表
// 的 SQL 数、堆分配增量与 p95/p99，并验证 totalResults、过滤与分页一致性。
func TestSCIMQueryPushdownPerformanceIntegration(t *testing.T) {
	if os.Getenv("SCIM_PERF_TEST") != "1" {
		t.Skip("SCIM_PERF_TEST not set")
	}
	dsn := os.Getenv("TEST_PG_DSN")
	if dsn == "" {
		dsn = os.Getenv("E2E_DB_DSN")
	}
	if dsn == "" {
		t.Skip("TEST_PG_DSN not set")
	}
	driver := os.Getenv("TEST_DB_DRIVER")
	if driver == "" {
		driver = "postgres"
	}
	rows := 50000
	if raw := os.Getenv("SCIM_PERF_ROWS"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			rows = parsed
		}
	}
	gdb, err := db.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	const tenantID = "t_scim_perf_int"
	const (
		uPrefix = "u_perf_"
		gPrefix = "g_perf_"
	)
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM scim_group_members WHERE group_id LIKE ? OR member_id LIKE ?`, gPrefix+"%", uPrefix+"%").Error
		_ = gdb.Exec(`DELETE FROM scim_groups WHERE id LIKE ?`, gPrefix+"%").Error
		_ = gdb.Exec(`DELETE FROM scim_user_ext WHERE user_id LIKE ?`, uPrefix+"%").Error
		_ = gdb.Exec(`DELETE FROM users WHERE id LIKE ?`, uPrefix+"%").Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	}
	cleanup()
	defer cleanup()

	now := time.Now().UTC().Truncate(time.Second)
	tenant := domain.Tenant{
		ID: tenantID, Code: "scim_perf_int", Name: "SCIM Perf Integration", Status: domain.AccountActive,
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", CreatedAt: now, UpdatedAt: now,
	}
	if err := gdb.Create(&tenant).Error; err != nil {
		t.Fatal(err)
	}
	users := make([]domain.User, 0, rows)
	for i := 0; i < rows; i++ {
		users = append(users, domain.User{
			ID: fmt.Sprintf("%s%06d", uPrefix, i), TenantID: tenantID,
			Username: fmt.Sprintf("perf-user-%06d", i), Email: fmt.Sprintf("perf%06d@example.com", i),
			DisplayName: fmt.Sprintf("Perf User %06d", i), Status: domain.AccountActive,
			PasswordHash: "hash", Version: 1, CredentialVersion: 1,
			CreatedAt: now.Add(-time.Duration(i) * time.Millisecond), UpdatedAt: now,
		})
	}
	if err := gdb.CreateInBatches(&users, 500).Error; err != nil {
		t.Fatalf("seed users: %v", err)
	}
	group := domain.SCIMGroup{ID: gPrefix + "all", TenantID: tenantID, DisplayName: "Perf All", Version: 1, CreatedAt: now, UpdatedAt: now}
	if err := gdb.Create(&group).Error; err != nil {
		t.Fatalf("seed group: %v", err)
	}
	members := make([]domain.SCIMGroupMember, 0, rows)
	for i := 0; i < rows; i++ {
		members = append(members, domain.SCIMGroupMember{
			TenantID: tenantID, GroupID: group.ID,
			MemberID: fmt.Sprintf("%s%06d", uPrefix, i), MemberType: "User",
		})
	}
	if err := gdb.CreateInBatches(&members, 500).Error; err != nil {
		t.Fatalf("seed group members: %v", err)
	}

	store := db.New(gdb)
	userRepo := repository.NewGormUserRepository(store)
	orgRepo := repository.NewGormOrgRepository(store)
	userSvc := service.NewUserService(testsupport.UserServiceDeps(
		userRepo, orgRepo, protocolTenantPolicies{}, testsupport.NewMemberStore(userRepo),
	))
	prov := userSvc.SCIMProvisioner(repository.NewGormSCIMGroupRepository(store), repository.NewGormSCIMUserExtRepository(store))
	ctx := domain.WithTenant(context.Background(), tenantID)
	lister := NewLister(&userSource{provisioner: prov})
	target := fmt.Sprintf("perf-user-%06d", rows-1)

	capture := &scimQueryCountLogger{}
	gdb.Logger = capture
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	page, err := lister.List(ctx, Criteria{
		Filter: fmt.Sprintf(`userName eq "%s"`, target), StartIndex: 1, Count: 10,
	})
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if page.TotalResults != 1 {
		t.Fatalf("totalResults = %d, want 1", page.TotalResults)
	}
	if ids := resourceIDs(t, page.Resources); len(ids) != 1 || ids[0] != fmt.Sprintf("%s%06d", uPrefix, rows-1) {
		t.Fatalf("filtered ids = %v", ids)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	sqlCount := capture.queries()
	if sqlCount > 5 {
		t.Fatalf("filtered list issued %d SQL queries, want <=5", sqlCount)
	}

	// 分页一致性：totalResults 始终是过滤后的全集数量，跨页不重复。
	first, err := lister.List(ctx, Criteria{StartIndex: 1, Count: 50, SortBy: "userName", SortOrder: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := lister.List(ctx, Criteria{StartIndex: 51, Count: 50, SortBy: "userName", SortOrder: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	if first.TotalResults != rows || second.TotalResults != rows {
		t.Fatalf("page totals = %d/%d, want %d", first.TotalResults, second.TotalResults, rows)
	}
	seen := map[string]bool{}
	for _, resource := range append(first.Resources, second.Resources...) {
		obj, _ := resource.(map[string]any)
		id, _ := obj["id"].(string)
		if seen[id] {
			t.Fatalf("duplicate id across pages: %s", id)
		}
		seen[id] = true
	}
	if len(seen) != 100 {
		t.Fatalf("two pages returned %d unique ids, want 100", len(seen))
	}

	// 组成员过滤同样只返回一页并计数。
	capture.reset()
	groupPage, err := lister.List(ctx, Criteria{
		Filter: `groups.value eq "` + group.ID + `"`, StartIndex: 1, Count: 20,
	})
	if err != nil {
		t.Fatal(err)
	}
	if groupPage.TotalResults != rows || len(groupPage.Resources) != 20 {
		t.Fatalf("group filter total/page = %d/%d, want %d/20", groupPage.TotalResults, len(groupPage.Resources), rows)
	}
	if q := capture.queries(); q > 5 {
		t.Fatalf("group-filtered list issued %d SQL queries, want <=5", q)
	}

	// p95/p99：预热后重复查询同一精确过滤条件。
	for i := 0; i < 5; i++ {
		if _, err := lister.List(ctx, Criteria{Filter: fmt.Sprintf(`userName eq "%s"`, target), StartIndex: 1, Count: 10}); err != nil {
			t.Fatal(err)
		}
	}
	durations := make([]time.Duration, 0, 50)
	for i := 0; i < 50; i++ {
		start := time.Now()
		if _, err := lister.List(ctx, Criteria{Filter: fmt.Sprintf(`userName eq "%s"`, target), StartIndex: 1, Count: 10}); err != nil {
			t.Fatal(err)
		}
		durations = append(durations, time.Since(start))
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95 := durations[len(durations)*95/100]
	p99 := durations[len(durations)*99/100]
	t.Logf("rows=%d sqlQueries=%d allocBytes=%d p95=%s p99=%s", rows, sqlCount, allocated, p95, p99)
}
