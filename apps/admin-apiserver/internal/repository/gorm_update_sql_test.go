package repository_test

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// recordingPool 是 GORM ConnPool 的替身：记录真实下发的 SQL，并可控返回受影响行数。
// 这样无需数据库就能断言写语句的形状（是否 CAS、SET 列是否越界、是否有 upsert）。
type recordingPool struct {
	mu           sync.Mutex
	queries      []string
	rowsAffected int64
}

var errNoResultSet = errors.New("recording pool: no result set")

type fakeResult struct{ rows int64 }

func (r fakeResult) LastInsertId() (int64, error) { return 0, nil }
func (r fakeResult) RowsAffected() (int64, error) { return r.rows, nil }

func (p *recordingPool) PrepareContext(context.Context, string) (*sql.Stmt, error) {
	return nil, errNoResultSet
}

func (p *recordingPool) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	p.record(query)
	return fakeResult{rows: p.rowsAffected}, nil
}

func (p *recordingPool) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, errNoResultSet
}

func (p *recordingPool) QueryRowContext(context.Context, string, ...any) *sql.Row { return &sql.Row{} }

func (p *recordingPool) record(query string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.queries = append(p.queries, query)
}

func (p *recordingPool) updates() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.queries))
	for _, q := range p.queries {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "UPDATE") {
			out = append(out, q)
		}
	}
	return out
}

func newRecordingStore(t *testing.T, rowsAffected int64) (*db.Store, *recordingPool) {
	t.Helper()
	pool := &recordingPool{rowsAffected: rowsAffected}
	gdb, err := gorm.Open(
		postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}),
		&gorm.Config{
			DisableAutomaticPing: true,
			Logger:               logger.Default.LogMode(logger.Silent),
		},
	)
	if err != nil {
		t.Fatalf("open gorm with recording pool: %v", err)
	}
	// gorm.Open 会让 Dialector 先建真实连接池；替换成记录池后所有语句都走替身。
	gdb.ConnPool = pool
	gdb.Statement.ConnPool = pool
	return db.New(gdb), pool
}

func (p *recordingPool) all() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.queries...)
}

func tenantCtx() context.Context {
	return domain.WithTenant(context.Background(), "t_lock")
}

func errorsIsVersionConflict(err error) bool {
	return errors.Is(err, repository.ErrVersionConflict)
}

// setClause 提取 UPDATE 的 SET 段，便于断言「只写拥有的列」。
func setClause(t *testing.T, query string) string {
	t.Helper()
	upper := strings.ToUpper(query)
	start := strings.Index(upper, " SET ")
	if start < 0 {
		t.Fatalf("no SET clause in %q", query)
	}
	rest := query[start+len(" SET "):]
	if end := strings.Index(strings.ToUpper(rest), " WHERE "); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

func assertSetClause(t *testing.T, query string, must, mustNot []string) {
	t.Helper()
	clause := setClause(t, query)
	for _, want := range must {
		if !strings.Contains(clause, want) {
			t.Fatalf("SET clause missing %q: %q", want, clause)
		}
	}
	for _, banned := range mustNot {
		if strings.Contains(clause, banned) {
			t.Fatalf("SET clause must not contain %q: %q", banned, clause)
		}
	}
}

// users 表没有 version 列：Update 必须只写可变列，且不能把 id / tenant_id / created_at
// 写回（Save 会），也不能 upsert 出新行。
func TestGormUserRepositoryUpdateWritesOnlyOwnedColumns(t *testing.T) {
	store, pool := newRecordingStore(t, 1)
	repo := repository.NewGormUserRepository(store)
	if err := repo.Update(tenantCtx(), &domain.User{
		ID: "u1", TenantID: "t_lock", DisplayName: "n", Status: "active",
		CreatedAt: time.Unix(1, 0), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	queries := pool.updates()
	if len(queries) != 1 {
		t.Fatalf("expected exactly one UPDATE, got %v", queries)
	}
	q := queries[0]
	if !strings.Contains(q, `UPDATE "users" SET`) {
		t.Fatalf("unexpected statement: %q", q)
	}
	assertSetClause(t, q, []string{`"display_name"`, `"updated_at"`},
		[]string{`"id"`, `"tenant_id"`, `"created_at"`})
	if !strings.Contains(q, `id = $`) || !strings.Contains(q, `deleted_at IS NULL`) {
		t.Fatalf("WHERE must guard id + soft delete: %q", q)
	}
	if strings.Contains(strings.ToUpper(q), "ON CONFLICT") || strings.Contains(strings.ToUpper(q), "INSERT") {
		t.Fatalf("update must not upsert: %q", q)
	}
}

// TestGormDeleteIsSoftDelete 守 P0 软删回归：domain 实体的 DeletedAt 必须是
// gorm.DeletedAt，Delete() 才会生成 UPDATE ... SET "deleted_at" 而不是物理
// DELETE。物理删在有组织/绑定的用户与租户上会直接撞外键约束 500，
// 且读方法（如 auth-service 的用户状态直读）再也不能凭 deleted_at 过滤。
func TestGormDeleteIsSoftDelete(t *testing.T) {
	cases := []struct {
		name    string
		table   string
		perform func(*db.Store) error
	}{
		{"user", "users", func(store *db.Store) error {
			return repository.NewGormUserRepository(store).Delete(tenantCtx(), "u1")
		}},
		{"tenant", "tenants", func(store *db.Store) error {
			return repository.NewGormTenantRepository(store).Delete(context.Background(), "t1")
		}},
		{"org", "orgs", func(store *db.Store) error {
			return repository.NewGormOrgRepository(store, nil).Delete(tenantCtx(), "o1")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, pool := newRecordingStore(t, 1)
			if err := tc.perform(store); err != nil {
				t.Fatalf("delete: %v", err)
			}
			var softUpdate string
			for _, q := range pool.all() {
				upper := strings.ToUpper(q)
				if strings.HasPrefix(upper, "DELETE FROM") && strings.Contains(upper, `"`+tc.table+`"`) {
					t.Fatalf("%s must not be physically deleted: %q", tc.table, q)
				}
				if strings.HasPrefix(upper, "UPDATE") && strings.Contains(q, `"deleted_at"`) {
					softUpdate = q
				}
			}
			if softUpdate == "" {
				t.Fatalf("no soft-delete UPDATE found in %v", pool.all())
			}
			set := setClause(t, softUpdate)
			if !strings.Contains(set, `"deleted_at"`) {
				t.Fatalf("SET must write deleted_at: %q", set)
			}
			if !strings.Contains(strings.ToUpper(softUpdate), `"DELETED_AT" IS NULL`) {
				t.Fatalf("WHERE must skip already-deleted rows: %q", softUpdate)
			}
		})
	}
}

func TestGormTenantRepositoryUpdateWritesOnlyOwnedColumns(t *testing.T) {
	store, pool := newRecordingStore(t, 1)
	repo := repository.NewGormTenantRepository(store)
	if err := repo.Update(context.Background(), &domain.Tenant{
		ID: "t1", Code: "code", Name: "n", Status: "active", PolicyVersion: 2,
		CreatedAt: time.Unix(1, 0), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	queries := pool.updates()
	if len(queries) != 1 {
		t.Fatalf("expected exactly one UPDATE, got %v", queries)
	}
	// policy_version 是并发敏感的单调计数器，唯一写入点是 BumpPolicyVersion 的
	// SQL 原子递增；Update 绝不能写回 stale 值，否则会把并发递增的版本写小。
	assertSetClause(t, queries[0], []string{`"updated_at"`},
		[]string{`"id"`, `"code"`, `"created_at"`, `"policy_version"`})
	if !strings.Contains(queries[0], `deleted_at IS NULL`) {
		t.Fatalf("WHERE must guard soft delete: %q", queries[0])
	}
}

func TestGormOrgRepositoryUpdateWritesOnlyOwnedColumns(t *testing.T) {
	store, pool := newRecordingStore(t, 1)
	repo := repository.NewGormOrgRepository(store, nil)
	if err := repo.Update(tenantCtx(), &domain.Org{
		ID: "o1", TenantID: "t_lock", ParentID: "o0", Path: "/o0/o1", Name: "n",
		Code: "c", Status: "active", CreatedAt: time.Unix(1, 0), UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	queries := pool.updates()
	if len(queries) != 1 {
		t.Fatalf("expected exactly one UPDATE, got %v", queries)
	}
	assertSetClause(t, queries[0], []string{`"parent_id"`, `"path"`, `"updated_at"`},
		[]string{`"id"`, `"tenant_id"`, `"created_at"`})
}

// SCIM Group 的版本必须由 SQL 原子递增（version + 1），并以读到的版本做 CAS。
// 改回 `group.Version++` + 绝对写会同时破坏这两个断言。
func TestGormSCIMGroupUpdateUsesAtomicVersionCAS(t *testing.T) {
	store, pool := newRecordingStore(t, 1)
	repo := repository.NewGormSCIMGroupRepository(store)
	// 回读在替身池下失败是预期；此处只关心写语句的形状。
	_ = repo.Update(tenantCtx(), &domain.SCIMGroup{ID: "g1", TenantID: "t_lock", DisplayName: "n", Version: 3})
	queries := pool.updates()
	if len(queries) != 1 {
		t.Fatalf("expected exactly one UPDATE, got %v", queries)
	}
	q := queries[0]
	assertSetClause(t, q, []string{"version + 1"}, []string{`"id"`, `"tenant_id"`, `"created_at"`})
	if !strings.Contains(q, `version = $`) {
		t.Fatalf("UPDATE must CAS on version: %q", q)
	}
}

// CAS 未命中必须返回 409 语义（ErrVersionConflict），不能静默成功。
func TestGormSCIMGroupUpdateReportsVersionConflict(t *testing.T) {
	store, _ := newRecordingStore(t, 0)
	repo := repository.NewGormSCIMGroupRepository(store)
	err := repo.Update(tenantCtx(), &domain.SCIMGroup{ID: "g1", TenantID: "t_lock", DisplayName: "n", Version: 3})
	if !errorsIsVersionConflict(err) {
		t.Fatalf("expected ErrVersionConflict, got %v", err)
	}
}
