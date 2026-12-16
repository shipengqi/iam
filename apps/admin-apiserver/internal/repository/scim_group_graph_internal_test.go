package repository

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/db"
)

// ADMIN-25：嵌套组环检测必须用单条 member_type = 'Group' 查询读取组间边，
// 不能先列全部组再逐组查成员（N+1）。
func TestListGroupEdgesUsesSingleGroupQuery(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormSCIMGroupRepository(db.New(gdb))
	var err error
	stmts := captureStatements(t, gdb, func() {
		_, err = repo.ListGroupEdges(readCtx())
	})
	if err != nil {
		t.Fatalf("list group edges: %v", err)
	}
	if len(stmts) != 1 {
		t.Fatalf("expected exactly one select, got %d", len(stmts))
	}
	sql := stmts[0].SQL.String()
	if !strings.Contains(sql, "scim_group_members") || !strings.Contains(sql, "member_type = ") {
		t.Fatalf("group edge query must filter member_type in SQL: %q", sql)
	}
	if !holdsVar(stmts[0].Vars, "Group") {
		t.Fatalf("member_type var = %v, want Group", stmts[0].Vars)
	}
}

// ADMIN-25：validateGraphNoCycle 只下发一条边查询，不再扫描 scim_groups。
func TestValidateGraphNoCycleUsesSingleQuery(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormSCIMGroupRepository(db.New(gdb))
	var err error
	stmts := captureStatements(t, gdb, func() {
		err = validateGraphNoCycle(readCtx(), repo, "g1", nil)
	})
	if err != nil {
		t.Fatalf("validate graph: %v", err)
	}
	if len(stmts) != 1 {
		t.Fatalf("expected exactly one edge query, got %d", len(stmts))
	}
	sql := stmts[0].SQL.String()
	if strings.Contains(sql, "scim_groups") {
		t.Fatalf("cycle check must not scan groups table: %q", sql)
	}
	if !strings.Contains(sql, "member_type = ") || !holdsVar(stmts[0].Vars, "Group") {
		t.Fatalf("cycle check must query Group edges: %q vars=%v", sql, stmts[0].Vars)
	}
}
