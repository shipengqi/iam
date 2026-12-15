package repository

import (
	"strings"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/db"
)

func TestListRolePermissionIDsByRolesIsOneBoundedBatchQuery(t *testing.T) {
	gdb := dryGorm(t)
	repo := NewGormRBACRepository(db.New(gdb))
	var err error
	stmts := captureStatements(t, gdb, func() {
		_, err = repo.ListRolePermissionIDsByRoles(readCtx(), []string{"r1", "r2"})
	})
	if err != nil {
		t.Fatalf("batch role permissions: %v", err)
	}
	if len(stmts) != 1 {
		t.Fatalf("expected one batch select, got %d", len(stmts))
	}
	sql := stmts[0].SQL.String()
	if !strings.Contains(sql, `FROM "role_permissions"`) || !strings.Contains(sql, "role_id IN") {
		t.Fatalf("batch query must read role_permissions by role_id IN: %q", sql)
	}
	if !holdsVar(stmts[0].Vars, "r1") || !holdsVar(stmts[0].Vars, "r2") {
		t.Fatalf("batch query vars = %v, want role ids r1 and r2", stmts[0].Vars)
	}
	if !strings.Contains(sql, "LIMIT ") {
		t.Fatalf("batch query must carry a SQL bound: %q", sql)
	}
}
