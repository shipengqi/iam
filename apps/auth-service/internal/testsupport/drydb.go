package testsupport

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/callbacks"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
	"gorm.io/gorm/schema"
)

// DryStore 是不连库的 *db.Store：gorm 以 DryRun 构建 SQL，由 SQLCapture 记录。
//
// 它让「查询必须带 tenant_id」这类形状约束可以做成不需要 PG 的单测——
// 一旦有人在 Query 返回的 clone=2 句柄上再套 Session{NewDB: true}，
// 租户条件会从 SQL 里消失，断言立刻失败（AUTH-02）。
func NewDryStore(t *testing.T) (*db.Store, *SQLCapture) {
	t.Helper()
	capture := &SQLCapture{}
	gdb, err := gorm.Open(dryDialector{}, &gorm.Config{DryRun: true, Logger: capture})
	if err != nil {
		t.Fatalf("open dry-run db: %v", err)
	}
	return db.New(gdb), capture
}

// SQLCapture 是只记录 SQL 的 logger。绑定变量已在 Explain 阶段内联，
// 断言可以直接看到租户值本身。
type SQLCapture struct {
	mu   sync.Mutex
	sqls []string
}

func (c *SQLCapture) LogMode(logger.LogLevel) logger.Interface      { return c }
func (c *SQLCapture) Info(context.Context, string, ...interface{})  {}
func (c *SQLCapture) Warn(context.Context, string, ...interface{})  {}
func (c *SQLCapture) Error(context.Context, string, ...interface{}) {}

func (c *SQLCapture) Trace(_ context.Context, _ time.Time, fc func() (string, int64), _ error) {
	sql, _ := fc()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sqls = append(c.sqls, sql)
}

// SQLs 返回已记录的 SQL 快照。
func (c *SQLCapture) SQLs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.sqls...)
}

type dryDialector struct{ gorm.Dialector }

func (dryDialector) Name() string { return "dry" }

// Initialize 必须注册默认回调：gorm v1.31 把这一步交给 dialector，
// 漏掉时查询回调不执行，Statement.SQL 永远为空。
func (dryDialector) Initialize(gdb *gorm.DB) error {
	callbacks.RegisterDefaultCallbacks(gdb, &callbacks.Config{})
	return nil
}

func (dryDialector) Migrator(*gorm.DB) gorm.Migrator                     { return nil }
func (dryDialector) DataTypeOf(*schema.Field) string                     { return "text" }
func (dryDialector) DefaultValueOf(*schema.Field) clause.Expression      { return clause.Expr{SQL: "NULL"} }
func (dryDialector) BindVarTo(w clause.Writer, _ *gorm.Statement, _ any) { w.WriteByte('?') }

func (dryDialector) QuoteTo(w clause.Writer, str string) {
	w.WriteByte('"')
	w.WriteString(str)
	w.WriteByte('"')
}

// Explain 内联绑定变量，让租户值出现在被记录的 SQL 里。
func (dryDialector) Explain(sql string, vars ...any) string {
	var b strings.Builder
	next := 0
	for _, r := range sql {
		if r == '?' && next < len(vars) {
			b.WriteString(fmt.Sprint(vars[next]))
			next++
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
