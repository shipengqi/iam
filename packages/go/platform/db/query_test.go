package db_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// firstWhereExpr 读取 Query 注入的首条 WHERE 表达式，避免依赖 DryRun 的 SQL 构建。
func firstWhereExpr(tx *gorm.DB) clause.Expr {
	entry, ok := tx.Statement.Clauses[clause.Where{}.Name()]
	if !ok {
		return clause.Expr{}
	}
	where, ok := entry.Expression.(clause.Where)
	if !ok || len(where.Exprs) == 0 {
		return clause.Expr{}
	}
	expr, _ := where.Exprs[0].(clause.Expr)
	return expr
}

// rawNeedle 动态拼接，避免守卫测试自身命中源码守卫。
var rawNeedle = "." + "Raw("

// RecordingQuery 是测试 adapter：记录走了哪条 seam，再委托 dry-run Store。
type RecordingQuery struct {
	Specs    []db.QuerySpec
	delegate db.QueryPort
}

func (r *RecordingQuery) Query(ctx context.Context, spec db.QuerySpec) (*gorm.DB, error) {
	r.Specs = append(r.Specs, spec)
	return r.delegate.Query(ctx, spec)
}

var _ db.QueryPort = (*RecordingQuery)(nil)

// repoRoot 从包目录（packages/go/platform/db）向上四级回到仓库根。
func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", "..", "..", ".."))
}

func TestNoRawEscapeHatch(t *testing.T) {
	root := repoRoot(t)
	checkFile := func(path string) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if strings.Contains(string(data), rawNeedle) {
			t.Errorf("生产代码仍存在 Raw 逃生口: %s", path)
		}
	}

	if err := filepath.WalkDir(filepath.Join(root, "apps"), func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		checkFile(path)
		return nil
	}); err != nil {
		t.Fatalf("walk apps: %v", err)
	}

	dbDir := filepath.Join(root, "packages", "go", "platform", "db")
	entries, err := os.ReadDir(dbDir)
	if err != nil {
		t.Fatalf("read db dir: %v", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") {
			checkFile(filepath.Join(dbDir, entry.Name()))
		}
	}

	if _, ok := reflect.TypeOf(&db.Store{}).MethodByName("Raw"); ok {
		t.Error("Store.Raw 仍暴露在公开接口上")
	}
	if _, ok := reflect.TypeOf(&db.Store{}).MethodByName("Scoped"); ok {
		t.Error("Store.Scoped 仍暴露在公开接口上")
	}
}

func TestTenantOfQualifiesTable(t *testing.T) {
	store := newDryStore(t)
	ctx := domain.WithTenant(context.Background(), "t_001")
	spec, err := db.TenantOf(ctx, "users")
	if err != nil {
		t.Fatalf("tenant spec: %v", err)
	}
	tx, err := store.Query(ctx, spec)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	where := firstWhereExpr(tx)
	if where.SQL != "users.tenant_id = ?" {
		t.Fatalf("JOIN 场景必须生成表限定条件, got %q", where.SQL)
	}
	if len(where.Vars) != 1 || where.Vars[0] != "t_001" {
		t.Fatalf("限定条件应携带当前租户, got %v", where.Vars)
	}
	if got := whereExprCount(tx); got != 1 {
		t.Fatalf("Query 应只注入一条限定条件, got %d", got)
	}
}

func TestTenantOfRejectsInjection(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_001")
	for _, table := range []string{"", "1users", "users; DROP TABLE x", "users.tenant_id", "users--"} {
		if _, err := db.TenantOf(ctx, table); !errors.Is(err, db.ErrInvalidTable) {
			t.Errorf("TenantOf(%q) 应拒绝, got %v", table, err)
		}
	}
}

func TestSystemRequiresReason(t *testing.T) {
	if _, err := db.System(""); !errors.Is(err, db.ErrEmptySystemReason) {
		t.Fatalf("System(\"\") 应拒绝, got %v", err)
	}
	store := newDryStore(t)
	if _, err := store.Query(context.Background(), db.QuerySpec{}); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("零值 spec 应 fail-closed, got %v", err)
	}
	spec, err := db.System("policy-version")
	if err != nil {
		t.Fatalf("system spec: %v", err)
	}
	if spec.Reason() != "policy-version" || !spec.IsSystem() {
		t.Fatalf("系统 spec 应记录原因, got %+v", spec)
	}
}

func TestTenantFailClosed(t *testing.T) {
	if _, err := db.Tenant(context.Background()); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("无上下文应 fail-closed, got %v", err)
	}
	if _, err := db.TenantOf(context.Background(), "users"); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("TenantOf 无上下文应 fail-closed, got %v", err)
	}
}

func TestCrossTenantIsolation(t *testing.T) {
	store := newDryStore(t)
	queryFor := func(tenantID string) []interface{} {
		t.Helper()
		ctx := domain.WithTenant(context.Background(), tenantID)
		spec, err := db.Tenant(ctx)
		if err != nil {
			t.Fatalf("tenant spec %s: %v", tenantID, err)
		}
		tx, err := store.Query(ctx, spec)
		if err != nil {
			t.Fatalf("query %s: %v", tenantID, err)
		}
		where := firstWhereExpr(tx)
		if where.SQL != "tenant_id = ?" {
			t.Fatalf("缺少租户条件: %q", where.SQL)
		}
		return where.Vars
	}
	varsA := queryFor("tenantA")
	varsB := queryFor("tenantB")
	if !contains(varsA, "tenantA") || !contains(varsB, "tenantB") {
		t.Fatalf("租户变量未隔离: A=%v B=%v", varsA, varsB)
	}
}

func contains(values []interface{}, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestRecordingQuerySeam(t *testing.T) {
	store := newDryStore(t)
	recorder := &RecordingQuery{delegate: store}
	ctx := domain.WithTenant(context.Background(), "t_001")
	spec, err := db.TenantOf(ctx, "scim_groups")
	if err != nil {
		t.Fatalf("tenant spec: %v", err)
	}
	if _, err := recorder.Query(ctx, spec); err != nil {
		t.Fatalf("recording query: %v", err)
	}
	if len(recorder.Specs) != 1 {
		t.Fatalf("应记录一次查询, got %d", len(recorder.Specs))
	}
	if recorder.Specs[0].Table() != "scim_groups" || recorder.Specs[0].TenantID() != "t_001" {
		t.Fatalf("记录的 spec 不符: %+v", recorder.Specs[0])
	}
}
