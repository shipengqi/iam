package repository

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// dryGorm 返回一个只构建 SQL、不连数据库的句柄。SQL 形状断言（而不是行内容）
// 正是这一层要守的约束：主体归属哪张表、是否加锁、join 是 LEFT 还是 INNER。
func dryGorm(t *testing.T) *gorm.DB {
	t.Helper()
	gdb, err := gorm.Open(
		postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}),
		&gorm.Config{DryRun: true, DisableAutomaticPing: true, Logger: logger.Default.LogMode(logger.Silent)},
	)
	if err != nil {
		t.Fatalf("open dry-run gorm: %v", err)
	}
	return gdb
}

// captureQueries 记录一次调用期间下发的全部查询 SQL（DryRun 下保留 Statement.SQL）。
func captureQueries(t *testing.T, gdb *gorm.DB, run func()) []string {
	t.Helper()
	var sqls []string
	name := "rbac-binding-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		sqls = append(sqls, tx.Statement.SQL.String())
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	defer func() {
		if err := gdb.Callback().Query().Remove(name); err != nil {
			t.Fatalf("remove capture callback: %v", err)
		}
	}()
	run()
	return sqls
}

// 绑定主体有两套身份存储：账号在 users，client_credentials 服务账号的 svc_ subject
// 在 apps.service_account_id。锁错表会让合法绑定以 ErrRecordNotFound（HTTP 500）失败。
func TestLockBindingSubjectUsesOwningIdentityTable(t *testing.T) {
	cases := []struct {
		name    string
		binding domain.RoleBinding
		want    []string
		avoid   []string
		wantErr string
	}{
		{
			name:    "service account subject locks apps by service_account_id",
			binding: domain.RoleBinding{UserID: "svc_0123456789abcdef0123456789ab"},
			want:    []string{`FROM "apps"`, "service_account_id = ", "FOR UPDATE"},
			avoid:   []string{`FROM "users"`},
		},
		{
			name:    "account subject locks users by id",
			binding: domain.RoleBinding{UserID: "u_0123456789abcdef0123456789ab"},
			want:    []string{`FROM "users"`, "id = ", "FOR UPDATE"},
			avoid:   []string{`FROM "apps"`},
		},
		{
			name:    "service account cannot hold an organization grant",
			binding: domain.RoleBinding{UserID: "svc_0123456789abcdef0123456789ab", OrgID: "o_1"},
			wantErr: "service account",
		},
		{
			name:    "service account cannot inherit",
			binding: domain.RoleBinding{UserID: "svc_0123456789abcdef0123456789ab", Inherit: true},
			wantErr: "service account",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gdb := dryGorm(t)
			var err error
			sqls := captureQueries(t, gdb, func() {
				err = lockBindingSubject(gdb, &tc.binding)
			})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want message containing %q", err, tc.wantErr)
				}
				if len(sqls) != 0 {
					t.Fatalf("rejected binding must not lock any row, got %v", sqls)
				}
				return
			}
			if err != nil {
				t.Fatalf("lock subject: %v", err)
			}
			if len(sqls) != 1 {
				t.Fatalf("expected exactly one locking read, got %v", sqls)
			}
			for _, want := range tc.want {
				if !strings.Contains(sqls[0], want) {
					t.Fatalf("SQL %q missing %q", sqls[0], want)
				}
			}
			for _, banned := range tc.avoid {
				if strings.Contains(sqls[0], banned) {
					t.Fatalf("SQL %q must not read %q", sqls[0], banned)
				}
			}
		})
	}
}

// INNER JOIN users 会把服务账号绑定从分页视图里整条抹掉：授权已生效却查不到，
// 也就无法撤回。两个主体表都必须是 LEFT JOIN，且搜索必须覆盖 app 名称。
func TestListBindingsPageKeepsServiceAccountBindings(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormRBACRepository(db.New(gdb))
	ctx := domain.WithTenant(context.Background(), "t_bindings")
	tenantWide := datascope.Scope{TenantWide: true}

	listSQL := func(t *testing.T, search string) string {
		t.Helper()
		query, err := repo.bindingsPageQuery(ctx, "", "", search, tenantWide)
		if err != nil {
			t.Fatalf("build bindings page query: %v", err)
		}
		var out []domain.RoleBinding
		sql := query.Distinct("role_bindings.*").Find(&out).Statement.SQL.String()
		if sql == "" {
			t.Fatal("no SQL built")
		}
		if !strings.Contains(sql, "LEFT JOIN users u") {
			t.Fatalf("bindings must not be filtered by an INNER JOIN users: %q", sql)
		}
		if !strings.Contains(sql, "LEFT JOIN apps a") {
			t.Fatalf("bindings must be joinable to apps for svc_ subjects: %q", sql)
		}
		return sql
	}

	plain := listSQL(t, "")
	if strings.Contains(plain, "a.name LIKE") {
		t.Fatalf("keyword predicate must only appear when a keyword is given: %q", plain)
	}
	searched := listSQL(t, "billing")
	if !strings.Contains(searched, "a.name LIKE") {
		t.Fatalf("keyword search must also match the service account name: %q", searched)
	}

	// Count 与 Find 必须各自构造：复用同一句柄会让分页读继承计数的投影。
	var total int64
	countQuery, err := repo.bindingsPageQuery(ctx, "", "", "", tenantWide)
	if err != nil {
		t.Fatalf("build count query: %v", err)
	}
	countSQL := countQuery.Distinct("role_bindings.id").Count(&total).Statement.SQL.String()
	if !strings.Contains(countSQL, `COUNT(DISTINCT("role_bindings"."id"))`) {
		t.Fatalf("count must stay a distinct binding count: %q", countSQL)
	}
	if strings.Contains(plain, `COUNT(`) {
		t.Fatalf("the paged read must not inherit the count projection: %q", plain)
	}
}
