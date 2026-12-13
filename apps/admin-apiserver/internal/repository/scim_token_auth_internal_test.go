package repository

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// renderedSCIMTokenAuth 渲染 GetByHash 下发的唯一一条读语句（dry-run，不连库）。
func renderedSCIMTokenAuth(t *testing.T, hash string) (string, []any) {
	t.Helper()
	gdb := dryGorm(t)
	repo := NewGormSCIMTokenRepository(db.New(gdb))
	var stmt *gorm.Statement
	name := "scim-token-auth-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		stmt = tx.Statement
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	if _, err := repo.GetByHash(context.Background(), hash); err != nil {
		t.Fatalf("GetByHash in dry-run must not fail: %v", err)
	}
	if stmt == nil {
		t.Fatal("GetByHash issued no query")
	}
	return stmt.SQL.String(), stmt.Vars
}

// ADMIN-09 regression: SCIM 的租户与主体都只来自 Bearer Token，认证查询一旦
// 只看 token_hash，停用/软删除租户与被停用用户的 Token 就保留了全部读写权限。
// 这里断言谓词形状：租户是 active 且未删除的 INNER JOIN；绑定用户是 active
// 且未删除的 LEFT JOIN（未绑定时不参与过滤）；未撤销条件不能被丢弃。
func TestSCIMTokenAuthQueryAdmitsOnlyActiveTenantAndUser(t *testing.T) {
	sql, vars := renderedSCIMTokenAuth(t, "3f786850e387550fdab836ed7e6dc881de23001b")

	for _, want := range []string{
		"scim_tokens.token_hash = ",
		"scim_tokens.revoked_at IS NULL",
		"JOIN tenants ON tenants.id = scim_tokens.tenant_id",
		"tenants.status = ",
		"tenants.deleted_at IS NULL",
		"LEFT JOIN users ON users.id = scim_tokens.user_id",
		"users.status = ",
		"users.deleted_at IS NULL",
		"scim_tokens.user_id IS NULL",
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("credential lookup %q missing %q", sql, want)
		}
	}
	// 绑定用户缺席不能把整条 Token 抹掉：users 只能有一个 LEFT JOIN 参与，
	// 租户则是准入条件本身，必须是 INNER JOIN。
	if strings.Count(sql, "JOIN users") != 1 || strings.Count(sql, "LEFT JOIN users") != 1 {
		t.Fatalf("bound-user predicate must be exactly one LEFT JOIN: %q", sql)
	}
	if strings.Contains(sql, "LEFT JOIN tenants") {
		t.Fatalf("tenant admission must be an INNER JOIN: %q", sql)
	}
	// 三张表都有 id/created_at 等同名列，SELECT * 会让租户/用户的值覆盖 Token 自身字段。
	if !strings.Contains(sql, "SELECT scim_tokens.*") {
		t.Fatalf("projection must stay scim_tokens.*: %q", sql)
	}
	// 状态谓词两侧都必须是 domain.AccountActive，而不是各自硬编码的字面量。
	active := 0
	for _, v := range vars {
		if s, ok := v.(string); ok && s == domain.AccountActive {
			active++
		}
	}
	if active != 2 {
		t.Fatalf("bound values %v must pin tenant and user status to %q twice", vars, domain.AccountActive)
	}
	if !containsVar(vars, "3f786850e387550fdab836ed7e6dc881de23001b") {
		t.Fatalf("bound values %v missing the token hash", vars)
	}
}
