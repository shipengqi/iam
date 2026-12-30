package repository

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/driver/mysql"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestAnalyticsAuditSQLForDialects(t *testing.T) {
	pg, err := analyticsAuditSQLFor("postgres")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pg.dateBucket, "AT TIME ZONE 'UTC'") || !strings.Contains(pg.outcomeExpr, "jsonb_typeof") {
		t.Fatalf("unexpected postgres expressions: %+v", pg)
	}
	if strings.Contains(pg.loginExpr, "BINARY") {
		t.Fatalf("postgres LIKE is already case-sensitive: %q", pg.loginExpr)
	}

	my, err := analyticsAuditSQLFor("mysql")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(my.dateBucket, "DATE_FORMAT") || !strings.Contains(my.outcomeExpr, "JSON_EXTRACT") {
		t.Fatalf("unexpected mysql expressions: %+v", my)
	}
	if !strings.Contains(my.loginExpr, "AS BINARY") {
		t.Fatalf("mysql login predicate must preserve case sensitivity: %q", my.loginExpr)
	}

	if _, err := analyticsAuditSQLFor("sqlite"); err == nil {
		t.Fatal("unsupported dialect must fail instead of guessing expressions")
	}
}

func captureAnalyticsSQL(t *testing.T, gdb *gorm.DB, run func()) []*gorm.Statement {
	t.Helper()
	var stmts []*gorm.Statement
	name := "r19-analytics-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		stmts = append(stmts, tx.Statement)
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	defer func() {
		_ = gdb.Callback().Query().Remove(name)
	}()
	run()
	return stmts
}

// R19：审计概览必须在 SQL 侧聚合，不能再按 created_at 升序 LIMIT 10000 截断。
func TestAnalyticsOverviewAggregatesAuditInSQL(t *testing.T) {
	gdb := dryGorm(t)
	store := db.New(gdb)
	s, err := db.QueryTenant(readCtx(), store)
	if err != nil {
		t.Fatal(err)
	}
	sql, err := analyticsAuditSQLFor(gdb.Dialector.Name())
	if err != nil {
		t.Fatal(err)
	}
	overview := &domain.AnalyticsOverview{}
	stmts := captureAnalyticsSQL(t, gdb, func() {
		if err := aggregateAuditOverview(s, sql, time.Now().UTC().AddDate(0, 0, -7), overview); err != nil {
			t.Fatal(err)
		}
	})
	var dailySQL, actionSQL string
	for _, stmt := range stmts {
		query := stmt.SQL.String()
		if strings.Contains(query, "LIMIT 10000") {
			t.Fatalf("analytics must not truncate audit rows: %s", query)
		}
		if strings.Contains(query, "COUNT(CASE WHEN") && strings.Contains(query, "GROUP BY") {
			dailySQL = query
		}
		if strings.Contains(query, "event_count") && strings.Contains(query, "GROUP BY") {
			actionSQL = query
		}
	}
	if dailySQL == "" {
		t.Fatalf("missing SQL daily aggregation in %d statements", len(stmts))
	}
	for _, want := range []string{"tenant_id =", "created_at >=", "TO_CHAR(", "jsonb_typeof", "success_count", "failure_count", "login_success_count", "login_failure_count", "GROUP BY"} {
		if !strings.Contains(dailySQL, want) {
			t.Fatalf("daily aggregation missing %q: %s", want, dailySQL)
		}
	}
	if actionSQL == "" {
		t.Fatalf("missing SQL top-actions aggregation in %d statements", len(stmts))
	}
	for _, want := range []string{"tenant_id =", "COUNT(*)", "GROUP BY", "ORDER BY event_count DESC, action ASC", "LIMIT"} {
		if !strings.Contains(actionSQL, want) {
			t.Fatalf("top-actions aggregation missing %q: %s", want, actionSQL)
		}
	}
}

func TestAnalyticsOverviewUsesMySQLExpressions(t *testing.T) {
	gdb, err := gorm.Open(
		mysql.New(mysql.Config{DSN: "user:pass@tcp(127.0.0.1:1)/iam?parseTime=true", SkipInitializeWithVersion: true}),
		&gorm.Config{DryRun: true, DisableAutomaticPing: true, Logger: logger.Default.LogMode(logger.Silent)},
	)
	if err != nil {
		t.Fatalf("open dry-run mysql gorm: %v", err)
	}
	store := db.New(gdb)
	ctx := domain.WithTenant(context.Background(), "t_analytics_mysql")
	s, err := db.QueryTenant(ctx, store)
	if err != nil {
		t.Fatal(err)
	}
	sql, err := analyticsAuditSQLFor(gdb.Dialector.Name())
	if err != nil {
		t.Fatal(err)
	}
	overview := &domain.AnalyticsOverview{}
	stmts := captureAnalyticsSQL(t, gdb, func() {
		if err := aggregateAuditOverview(s, sql, time.Now().UTC().AddDate(0, 0, -7), overview); err != nil {
			t.Fatal(err)
		}
	})
	var joined []string
	for _, stmt := range stmts {
		joined = append(joined, stmt.SQL.String())
	}
	all := strings.Join(joined, "\n")
	if !strings.Contains(all, "DATE_FORMAT(created_at, '%Y-%m-%d')") || !strings.Contains(all, "JSON_TYPE(JSON_EXTRACT(metadata, '$.outcome'))") {
		t.Fatalf("mysql overview must use mysql aggregation expressions:\n%s", all)
	}
	if strings.Contains(all, "LIMIT 10000") {
		t.Fatalf("mysql overview must not truncate audit rows:\n%s", all)
	}
}
