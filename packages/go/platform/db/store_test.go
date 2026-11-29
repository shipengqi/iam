package db_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/schema"
)

func TestResolveTenantRequiresContext(t *testing.T) {
	_, err := db.ResolveTenant(context.Background())
	if !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("expected ErrTenantContextMissing, got %v", err)
	}
}

func TestResolveTenantReadsTenantID(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_001")
	got, err := db.ResolveTenant(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "t_001" {
		t.Fatalf("got %q, want t_001", got)
	}
}

func TestResolveTenantSystemCallBypasses(t *testing.T) {
	got, err := db.ResolveTenant(domain.WithSystemCall(context.Background()))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "" {
		t.Fatalf("system call should return empty tenant, got %q", got)
	}
}

// --- Store.Query 的 interface 测试 ---
// 契约：Query 返回的句柄可安全复用；任意次链式调用都各自 clone Statement，
// 租户条件不会被调用方追加的 WHERE 累积污染。

type fakeDialector struct{ gorm.Dialector }

func (fakeDialector) Name() string                    { return "fake" }
func (fakeDialector) Initialize(*gorm.DB) error       { return nil }
func (fakeDialector) Migrator(*gorm.DB) gorm.Migrator { return nil }
func (fakeDialector) DataTypeOf(*schema.Field) string { return "text" }
func (fakeDialector) DefaultValueOf(*schema.Field) clause.Expression {
	return clause.Expr{SQL: "NULL"}
}
func (fakeDialector) BindVarTo(w clause.Writer, _ *gorm.Statement, _ interface{}) { w.WriteByte('?') }
func (fakeDialector) QuoteTo(w clause.Writer, str string) {
	w.WriteByte('"')
	w.WriteString(str)
	w.WriteByte('"')
}
func (fakeDialector) Explain(sql string, _ ...interface{}) string { return sql }

func newDryStore(t *testing.T) *db.Store {
	t.Helper()
	gormDB, err := gorm.Open(fakeDialector{}, &gorm.Config{DryRun: true})
	if err != nil {
		t.Fatalf("open dry-run db: %v", err)
	}
	return db.New(gormDB)
}

// whereExprCount 返回句柄 Statement 上 WHERE 子句的表达式数量。
func whereExprCount(tx *gorm.DB) int {
	c, ok := tx.Statement.Clauses[clause.Where{}.Name()]
	if !ok {
		return 0
	}
	wc, ok := c.Expression.(clause.Where)
	if !ok {
		return 0
	}
	return len(wc.Exprs)
}

func TestQueryHandleNoBleed(t *testing.T) {
	store := newDryStore(t)
	ctx := domain.WithTenant(context.Background(), "t_001")
	spec, err := db.Tenant(ctx)
	if err != nil {
		t.Fatalf("tenant spec: %v", err)
	}
	base, err := store.Query(ctx, spec)
	if err != nil {
		t.Fatalf("query: %v", err)
	}

	want := whereExprCount(base) // 应只有 tenant_id 一条
	if want != 1 {
		t.Fatalf("Query 应注入一条 tenant_id 条件, got %d", want)
	}
	q1 := base.Where("a = ?", 1)
	q2 := base.Where("b = ?", 2)

	if got := whereExprCount(q1); got != want+1 {
		t.Fatalf("q1 WHERE 表达式数 = %d, want %d（ tenant_id + a ）", got, want+1)
	}
	if got := whereExprCount(q2); got != want+1 {
		t.Fatalf("q2 WHERE 表达式数 = %d, want %d（ tenant_id + b，未累积 a ）", got, want+1)
	}
	if got := whereExprCount(base); got != want {
		t.Fatalf("Query 句柄被派生查询污染：WHERE 表达式数 = %d, want %d", got, want)
	}
	if q1.Statement == q2.Statement || q1.Statement == base.Statement {
		t.Fatal("派生查询未 clone Statement，句柄不可安全复用")
	}

	// 再派生一次，确认句柄仍干净。
	q3 := base.Where("c = ?", 3)
	if got := whereExprCount(q3); got != want+1 {
		t.Fatalf("q3 WHERE 表达式数 = %d, want %d", got, want+1)
	}
}

func TestQuerySystemHasNoTenantCondition(t *testing.T) {
	store := newDryStore(t)
	spec, err := db.System("test-seed")
	if err != nil {
		t.Fatalf("system spec: %v", err)
	}
	handle, err := store.Query(context.Background(), spec)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if got := whereExprCount(handle); got != 0 {
		t.Fatalf("system call 不应带 WHERE 条件, got %d", got)
	}
}

func TestQueryRequiresTenantContext(t *testing.T) {
	store := newDryStore(t)
	spec, err := db.Tenant(context.Background())
	if !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("expected ErrTenantContextMissing, got %v", err)
	}
	if _, err := store.Query(context.Background(), spec); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("Query 应 fail-closed, got %v", err)
	}
}
