package authn_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/testsupport"
)

// 本文件的契约：GormFactorReader 的每条 SQL 都必须带 tenant_id 条件。
// 历史缺陷（AUTH-02）是在 Query 返回的 clone=2 模板上再套
// Session{NewDB: true}，新建空 Statement 把租户条件整条丢弃。
// 这里读取 gorm 真正构建出来的 SQL，不依赖真实库。

// TestFactorsQueriesCarryTenantScope 是 AUTH-02 的回归测试：
// users 与 authenticators 两条查询都必须带 tenant_id 条件与当前租户值。
func TestFactorsQueriesCarryTenantScope(t *testing.T) {
	store, capture := testsupport.NewDryStore(t)
	reader := authn.NewGormFactorReader(store)

	if _, err := reader.Factors(context.Background(), "t_alpha", "u1"); err != nil {
		t.Fatalf("factors: %v", err)
	}
	sqls := capture.SQLs()
	if len(sqls) != 2 {
		t.Fatalf("期望 users + authenticators 两条查询, got %d: %v", len(sqls), sqls)
	}

	wants := []struct {
		table string
		where string
	}{
		{table: "users", where: "tenant_id = t_alpha AND id = u1"},
		{table: "authenticators", where: "tenant_id = t_alpha AND"},
	}
	for i, want := range wants {
		sql := sqls[i]
		if !strings.Contains(sql, want.table) {
			t.Errorf("第 %d 条查询未命中 %s: %s", i+1, want.table, sql)
		}
		if !strings.Contains(sql, want.where) {
			t.Errorf("第 %d 条查询丢失租户条件 %q: %s", i+1, want.where, sql)
		}
	}
}

// TestFactorsDoesNotLeakAcrossTenants：同一 userID 在两个租户下必须各自
// 只带自己的租户条件，且句柄复用时不会把上一次的租户串进下一次查询。
func TestFactorsDoesNotLeakAcrossTenants(t *testing.T) {
	store, capture := testsupport.NewDryStore(t)
	reader := authn.NewGormFactorReader(store)

	if _, err := reader.Factors(context.Background(), "t_alpha", "u1"); err != nil {
		t.Fatalf("alpha: %v", err)
	}
	if _, err := reader.Factors(context.Background(), "t_beta", "u1"); err != nil {
		t.Fatalf("beta: %v", err)
	}
	sqls := capture.SQLs()
	if len(sqls) != 4 {
		t.Fatalf("期望 4 条查询, got %d: %v", len(sqls), sqls)
	}
	for i, sql := range sqls {
		want := "tenant_id = t_alpha"
		if i >= 2 {
			want = "tenant_id = t_beta"
		}
		if !strings.Contains(sql, want) {
			t.Errorf("第 %d 条查询未绑定 %q: %s", i+1, want, sql)
		}
	}
}

// TestFactorsFailsClosedWithoutTenant：没有租户上下文时不得退化成无过滤查询。
func TestFactorsFailsClosedWithoutTenant(t *testing.T) {
	store, capture := testsupport.NewDryStore(t)
	reader := authn.NewGormFactorReader(store)
	if _, err := reader.Factors(context.Background(), "", "u1"); err == nil {
		t.Fatal("空租户必须 fail-closed")
	}
	if sqls := capture.SQLs(); len(sqls) != 0 {
		t.Fatalf("fail-closed 时不应发出查询, got %v", sqls)
	}
}
