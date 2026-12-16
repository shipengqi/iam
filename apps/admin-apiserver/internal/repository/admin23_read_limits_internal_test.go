package repository

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// ADMIN-23：非分页列表必须带 SQL 上限，聚合必须留在 SQL 侧，
// 组织数据范围必须下推成谓词而不是先取出全租户再在 Go 里筛。

func readCtx() context.Context {
	return domain.WithTenant(context.Background(), "t_admin23")
}

func TestFE21RoleSelectionFiltersCountAndPageByEffectiveBinding(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormRBACRepository(db.New(gdb))
	stmts := captureStatements(t, gdb, func() {
		if _, _, err := repo.ListRoles(readCtx(), "needle", datascope.Scope{TenantWide: true}, 50, 20, "selected_org"); err != nil {
			t.Fatal(err)
		}
	})
	outer := 0
	for _, stmt := range stmts {
		sql := stmt.SQL.String()
		// DryRun also invokes callbacks while rendering the nested subquery.
		if strings.HasPrefix(sql, "SELECT role_bindings.role_id") {
			continue
		}
		outer++
		if !strings.Contains(sql, "role_bindings.org_id =") || !strings.Contains(sql, "role_bindings.revoked_at IS NULL") || !holdsVar(stmt.Vars, "selected_org") {
			t.Fatalf("selected organization and effective bindings must constrain both reads: %s %v", sql, stmt.Vars)
		}
	}
	if outer != 2 {
		t.Fatalf("want count and page, got %d", outer)
	}
}

// captureStatements 记录一次调用下发的语句（SQL 与 Vars），
// 让断言同时覆盖「谓词进了 SQL」和「绑定的是什么值」。
func captureStatements(t *testing.T, gdb *gorm.DB, run func()) []*gorm.Statement {
	t.Helper()
	var stmts []*gorm.Statement
	name := "admin23-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		stmts = append(stmts, tx.Statement)
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	defer func() {
		if err := gdb.Callback().Query().Remove(name); err != nil {
			t.Fatalf("remove capture callback: %v", err)
		}
	}()
	run()
	return stmts
}

func holdsVar(vars []any, want any) bool {
	for _, v := range vars {
		if fmt.Sprint(v) == fmt.Sprint(want) {
			return true
		}
	}
	return false
}

// 这些接口没有分页参数，因此每个 SELECT 都必须自带 ListCap。
func TestNonPaginatedListsCarrySQLLimit(t *testing.T) {
	cases := []struct {
		name string
		list func(t *testing.T, store *db.Store, ctx context.Context) error
	}{
		{"apps", func(_ *testing.T, store *db.Store, ctx context.Context) error {
			_, err := NewGormAppRepository(store).List(ctx)
			return err
		}},
		{"webhooks", func(_ *testing.T, store *db.Store, ctx context.Context) error {
			_, err := NewGormWebhookRepository(store).List(ctx)
			return err
		}},
		{"identity providers", func(_ *testing.T, store *db.Store, ctx context.Context) error {
			_, err := NewGormIdentityProviderRepository(store).List(ctx)
			return err
		}},
		{"scim tokens", func(_ *testing.T, store *db.Store, ctx context.Context) error {
			_, err := NewGormSCIMTokenRepository(store).List(ctx)
			return err
		}},
		{"group grants", func(_ *testing.T, store *db.Store, ctx context.Context) error {
			_, err := NewGormGroupGrantRepository(store).List(ctx, "")
			return err
		}},
		{"role permissions", func(_ *testing.T, store *db.Store, ctx context.Context) error {
			_, err := NewGormRBACRepository(store).ListRolePermissions(ctx, "r1")
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gdb := dryGorm(t)
			var err error
			stmts := captureStatements(t, gdb, func() {
				err = tc.list(t, db.New(gdb), readCtx())
			})
			if err != nil {
				t.Fatalf("list: %v", err)
			}
			if len(stmts) != 1 {
				t.Fatalf("expected exactly one select, got %d", len(stmts))
			}
			sql := stmts[0].SQL.String()
			if !strings.Contains(sql, "LIMIT ") {
				t.Fatalf("list read has no SQL limit: %q", sql)
			}
			if !holdsVar(stmts[0].Vars, ListCap) {
				t.Fatalf("limit must be ListCap (%d), vars = %v", ListCap, stmts[0].Vars)
			}
		})
	}
}

// 分页读也会收到 limit=-1（GORM 语义是取消 LIMIT）。仓储必须自己收敛，
// 不能依赖 handler 的校验成为唯一防线。
func TestBoundedLimitNeverCancelsSQLLimit(t *testing.T) {
	cases := []struct {
		limit int
		want  int
	}{
		{-1, ListCap},
		{0, ListCap},
		{ListCap + 1, ListCap},
		{20, 20},
		{ListCap, ListCap},
	}
	for _, tc := range cases {
		if got := boundedLimit(tc.limit); got != tc.want {
			t.Fatalf("boundedLimit(%d) = %d, want %d", tc.limit, got, tc.want)
		}
	}

	gdb := dryGorm(t)
	repo := NewGormRBACRepository(db.New(gdb))
	stmts := captureStatements(t, gdb, func() {
		if _, _, err := repo.ListRoles(readCtx(), "", datascope.Scope{TenantWide: true}, 0, -1, ""); err != nil {
			t.Fatalf("list roles: %v", err)
		}
	})
	if len(stmts) != 2 {
		t.Fatalf("expected count and page queries, got %d", len(stmts))
	}
	page := stmts[1].SQL.String()
	if !strings.Contains(page, "LIMIT ") || !holdsVar(stmts[1].Vars, ListCap) {
		t.Fatalf("limit=-1 must be capped to %d: %q vars=%v", ListCap, page, stmts[1].Vars)
	}
}

// 租户级读不加组织谓词；组织级读把范围写进 WHERE，COUNT 与分页共用同一谓词。
func TestRoleListPushesOrgScopeIntoSQL(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormRBACRepository(db.New(gdb))

	stmts := captureStatements(t, gdb, func() {
		if _, _, err := repo.ListRoles(readCtx(), "", datascope.Scope{TenantWide: true}, 0, 20, ""); err != nil {
			t.Fatalf("tenant-wide list: %v", err)
		}
	})
	if len(stmts) != 2 {
		t.Fatalf("expected count and page queries, got %d", len(stmts))
	}
	for _, stmt := range stmts {
		if strings.Contains(stmt.SQL.String(), "org_id IN") {
			t.Fatalf("tenant-wide read must not filter by organization: %q", stmt.SQL.String())
		}
	}

	stmts = captureStatements(t, gdb, func() {
		scope := datascope.Scope{
			Orgs:  map[string]bool{"o1": true},
			Paths: map[string]string{"o1": "/o1"},
		}
		if _, _, err := repo.ListRoles(readCtx(), "", scope, 0, 20, ""); err != nil {
			t.Fatalf("scoped list: %v", err)
		}
	})
	if len(stmts) != 2 {
		t.Fatalf("expected count and page queries, got %d", len(stmts))
	}
	for _, stmt := range stmts {
		sql := stmt.SQL.String()
		if !strings.Contains(sql, "scope_type = ") || !strings.Contains(sql, "org_id IN ") {
			t.Fatalf("scoped read must filter roles in SQL: %q", sql)
		}
		if !holdsVar(stmt.Vars, "o1") {
			t.Fatalf("scope org ids must be bound as vars: %q vars=%v", sql, stmt.Vars)
		}
	}

	// 空范围是「看不到任何行」，必须短路成空结果而不是无谓词的全表扫描。
	stmts = captureStatements(t, gdb, func() {
		roles, total, err := repo.ListRoles(readCtx(), "", datascope.Scope{}, 0, 20, "")
		if err != nil || total != 0 || len(roles) != 0 {
			t.Fatalf("empty scope roles=%v total=%d err=%v", roles, total, err)
		}
	})
	if len(stmts) != 0 {
		t.Fatalf("empty scope must not reach the database: %q", stmts[0].SQL.String())
	}
}

// 继承型授权的作用面是整棵子树：只有子树全部在范围内才可观测。
// 谓词因此拆成两套组织集合，而不是简单地 org_id IN (...) 。
func TestBindingScopePredicateSplitsInheritingOrgs(t *testing.T) {
	scope := datascope.Scope{
		Orgs: map[string]bool{"o1": true, "o2": true},
		Paths: map[string]string{
			"o1": "/o1", "o1a": "/o1/o1a", // o1a 不在范围内：o1 上的继承授权不可观测
			"o2": "/o2", // o2 的子树完整：继承授权可观测
		},
	}
	q := bindingScopePredicate(dryGorm(t).Table("role_bindings"), scope)
	var rows []domain.RoleBinding
	stmt := q.Find(&rows).Statement
	sql := stmt.SQL.String()
	if !strings.Contains(sql, "role_bindings.inherit") || !strings.Contains(sql, "role_bindings.org_id IN") {
		t.Fatalf("inheriting grants need their own SQL predicate: %q", sql)
	}
	// 绑定顺序：普通集合、继承集合；只有 o2 通过整棵子树的检查。
	if got, want := fmt.Sprint(stmt.Vars), "[false o1 o2 true o2]"; got != want {
		t.Fatalf("scope vars = %q, want %q", got, want)
	}

	// 空范围同样不得退化成无谓词查询。
	if !orgReadScopeEmpty(datascope.Scope{}) {
		t.Fatal("empty scope must be detected before building SQL")
	}
}

// 管理台绑定分页读曾是 limit=-1 的全租户扫描：组织范围必须进 WHERE，
// 越界的 limit 必须在 SQL 收敛，COUNT 与分页读看到同一批行。
func TestBindingPagePushesScopeAndLimitIntoSQL(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormRBACRepository(db.New(gdb))
	scope := datascope.Scope{
		Orgs:  map[string]bool{"o1": true},
		Paths: map[string]string{"o1": "/o1"},
	}
	stmts := captureStatements(t, gdb, func() {
		if _, _, err := repo.ListBindingsPage(readCtx(), "", "", "", scope, 0, -1); err != nil {
			t.Fatalf("binding page: %v", err)
		}
	})
	if len(stmts) != 2 {
		t.Fatalf("expected count and page queries, got %d", len(stmts))
	}
	for _, stmt := range stmts {
		if !strings.Contains(stmt.SQL.String(), "role_bindings.inherit") {
			t.Fatalf("binding scope predicate missing from SQL: %q", stmt.SQL.String())
		}
	}
	page := stmts[1].SQL.String()
	if !strings.Contains(page, "LIMIT ") || !holdsVar(stmts[1].Vars, ListCap) {
		t.Fatalf("limit=-1 must be capped to %d: %q vars=%v", ListCap, page, stmts[1].Vars)
	}
}

// SoD 读限定单个主体：空 subject 会退化成全租户扫描，必须在构造 SQL 前拒绝。
func TestListBindingsRequiresSubject(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormRBACRepository(db.New(gdb))
	stmts := captureStatements(t, gdb, func() {
		if _, err := repo.ListBindings(readCtx(), "  ", datascope.Scope{TenantWide: true}); err == nil {
			t.Fatal("empty subject must be rejected")
		}
	})
	if len(stmts) != 0 {
		t.Fatalf("rejected subject must not reach the database: %q", stmts[0].SQL.String())
	}
}

// passkey 用户数必须由 COUNT(DISTINCT user_id) 得出，而不是把每行 user_id
// 读进 Go 内存再取长度。
func TestAnalyticsCountsPasskeyUsersInSQL(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormAnalyticsRepository(db.New(gdb))
	stmts := captureStatements(t, gdb, func() {
		if _, err := repo.passkeyUserCount(readCtx()); err != nil {
			t.Fatalf("passkey user count: %v", err)
		}
	})
	if len(stmts) != 1 {
		t.Fatalf("expected one aggregate query, got %d", len(stmts))
	}
	sql := stmts[0].SQL.String()
	if !strings.Contains(sql, "COUNT(DISTINCT(") {
		t.Fatalf("passkey users must be aggregated in SQL: %q", sql)
	}
	if strings.Contains(sql, "SELECT DISTINCT") {
		t.Fatalf("user ids must not be selected into Go memory: %q", sql)
	}
	if !strings.Contains(sql, "webauthn_credentials") {
		t.Fatalf("aggregate must target the credential table: %q", sql)
	}
}
