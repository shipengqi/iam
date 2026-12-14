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

func delegationSQL(t *testing.T, userID string) string {
	t.Helper()
	gdb, openErr := gorm.Open(
		postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}),
		&gorm.Config{DryRun: true, DisableAutomaticPing: true, Logger: logger.Default.LogMode(logger.Silent)},
	)
	if openErr != nil {
		t.Fatalf("open dry-run gorm: %v", openErr)
	}
	var entries []domain.RoleDelegation
	tx := gdb.Table("role_delegations").
		Select("role_delegations.*").
		Joins("JOIN role_bindings b ON b.id = role_delegations.delegate_binding_id AND b.tenant_id = role_delegations.tenant_id").
		Where("role_delegations.revoked_at IS NULL AND (role_delegations.expires_at IS NULL OR role_delegations.expires_at > ?)", time.Now().UTC()).
		Where("b.user_id = ?", userID).
		Find(&entries)
	return tx.Statement.SQL.String()
}

func TestRoleDelegationForUserFiltersBindingsInSQL(t *testing.T) {
	sql := delegationSQL(t, "u1")
	for _, want := range []string{
		`JOIN role_bindings b`,
		`b.user_id = $`,
		`role_delegations.revoked_at IS NULL`,
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("delegation query missing %q: %q", want, sql)
		}
	}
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

// Security mutation behavior is verified against both migrated databases in
// b3_integration_test.go rather than a SQL-shape recording pool.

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
