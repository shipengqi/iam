package repository

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// ADMIN-16: 组织子树前缀查询必须转义 `\` / `%` / `_`，并显式声明 ESCAPE，
// 否则 `org_a` 中的 `_` 会匹配任意单字符，把 `orgXa/...` 之类的兄弟路径当成后代。
func TestOrgSubtreePrefixEscapesLikeWildcards(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"/org_a", `/org\_a/%`},
		{"/org_a/", `/org\_a/%`},
		{"/org_100%", `/org\_100\%/%`},
		{`/org\x`, `/org\\x/%`},
	} {
		if got := orgSubtreePrefix(tc.path); got != tc.want {
			t.Errorf("orgSubtreePrefix(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestOrgSubtreeQueryDeclaresEscapeAndBindsEscapedPattern(t *testing.T) {
	store := dryStore(t)
	ctx := domain.WithTenant(context.Background(), "t_like")
	q, err := db.QueryTenant(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	var list []domain.Org
	stmt := orgSubtreeWhere(q.Model(&domain.Org{}), "/org_a").Find(&list).Statement
	if sql := stmt.SQL.String(); !strings.Contains(sql, `ESCAPE '\'`) {
		t.Fatalf("subtree query must declare ESCAPE: %s", sql)
	}
	found := false
	for _, v := range stmt.Vars {
		if s, ok := v.(string); ok && s == `/org\_a/%` {
			found = true
		}
	}
	if !found {
		t.Fatalf("subtree query did not bind escaped pattern: %#v", stmt.Vars)
	}

	// CountChildren 复用同一个转义前缀，但只数后代：把自身算进去会让所有删除都被
	// ORG_HAS_CHILDREN 拒绝（内存仓储的 IsDescendantOf 语义不含自身）。
	var count int64
	countStmt := orgDescendantWhere(q.Model(&domain.Org{}), "/org_a").Count(&count).Statement
	if sql := countStmt.SQL.String(); strings.Contains(sql, "path = ?") || !strings.Contains(sql, `ESCAPE '\'`) {
		t.Fatalf("child count must match descendants only with ESCAPE: %s", sql)
	}
}
