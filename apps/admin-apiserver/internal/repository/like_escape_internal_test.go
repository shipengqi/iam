package repository

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// ADMIN-29: likePattern 会转义 `\` / `%` / `_`，但只有 SQL 显式声明
// ESCAPE '\' 时数据库才会把反斜杠当作转义符；否则关键字里的通配符仍会
// 按字面量之外的语义匹配（PostgreSQL / MySQL 默认转义行为也不一致）。
func TestLikeSearchClausesDeclareEscape(t *testing.T) {
	const keyword = `a_b%c\d`
	const escaped = `%a\_b\%c\\d%`
	ctx := domain.WithTenant(context.Background(), "t_like_escape")
	tenantWide := datascope.Scope{TenantWide: true}

	cases := []struct {
		name      string
		likeCount int
		run       func(store *db.Store) error
	}{
		{"members", 5, func(store *db.Store) error {
			_, err := NewGormMemberRepository(store).ListScoped(ctx, tenantWide, "", keyword, "", 0, 20)
			return err
		}},
		{"organizations", 2, func(store *db.Store) error {
			_, err := NewGormOrgRepository(store).ListByTenant(ctx, keyword, 0, 20)
			return err
		}},
		{"roles", 3, func(store *db.Store) error {
			_, _, err := NewGormRBACRepository(store).ListRoles(ctx, keyword, tenantWide, 0, 20, "")
			return err
		}},
		{"permissions", 4, func(store *db.Store) error {
			_, _, err := NewGormRBACRepository(store).ListPermissions(ctx, keyword, 0, 20)
			return err
		}},
		{"bindings", 6, func(store *db.Store) error {
			_, _, err := NewGormRBACRepository(store).ListBindingsPage(ctx, "", "", keyword, tenantWide, 0, 20)
			return err
		}},
		{"abac list", 3, func(store *db.Store) error {
			_, err := NewGormABACPolicyStore(store).List(ctx, keyword, 0, 20)
			return err
		}},
		{"abac count", 3, func(store *db.Store) error {
			_, err := NewGormABACPolicyStore(store).Count(ctx, keyword)
			return err
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gdb := dryGorm(t)
			var err error
			stmts := captureStatements(t, gdb, func() {
				err = tc.run(db.New(gdb))
			})
			if err != nil {
				t.Fatalf("query: %v", err)
			}
			if len(stmts) == 0 {
				t.Fatal("no SQL built")
			}
			for _, stmt := range stmts {
				sql := stmt.SQL.String()
				if got := strings.Count(sql, `ESCAPE '\'`); got != tc.likeCount {
					t.Fatalf("SQL %q has %d ESCAPE clauses, want %d", sql, got, tc.likeCount)
				}
				if got := strings.Count(sql, "LIKE "); got != tc.likeCount {
					t.Fatalf("SQL %q has %d LIKE predicates, want %d", sql, got, tc.likeCount)
				}
				if !holdsVar(stmt.Vars, escaped) {
					t.Fatalf("SQL %q did not bind escaped pattern %q: vars=%v", sql, escaped, stmt.Vars)
				}
			}
		})
	}
}
