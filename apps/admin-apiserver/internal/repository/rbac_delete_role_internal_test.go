package repository

import (
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
)

// ADMIN-20：软删角色必须同事务清理四类引用（组绑定、委托、互斥规则、
// 子角色父指针）以及角色-权限关联，否则会留下悬空引用，后续更新子角色
// 还会因父角色已软删而失败。
func TestDeleteRoleWithReferencesCleansAllReferences(t *testing.T) {
	gdb := dryGorm(t)
	// 只构建 SQL、不开启默认事务，避免 BeginTransaction 触达真实数据库。
	gdb.Config.SkipDefaultTransaction = true
	var sqls []string
	record := func(tx *gorm.DB) {
		if sql := tx.Statement.SQL.String(); sql != "" {
			sqls = append(sqls, sql)
		}
	}
	const updateName = "delete-role-capture-update"
	const deleteName = "delete-role-capture-delete"
	if err := gdb.Callback().Update().After("gorm:update").Register(updateName, record); err != nil {
		t.Fatalf("register update capture: %v", err)
	}
	if err := gdb.Callback().Delete().After("gorm:delete").Register(deleteName, record); err != nil {
		t.Fatalf("register delete capture: %v", err)
	}
	t.Cleanup(func() {
		_ = gdb.Callback().Update().Remove(updateName)
		_ = gdb.Callback().Delete().Remove(deleteName)
	})

	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	if err := deleteRoleWithReferences(gdb, "r_1", now); err != nil {
		t.Fatalf("deleteRoleWithReferences: %v; sqls=%v", err, sqls)
	}
	if len(sqls) != 7 {
		t.Fatalf("expected 7 statements (role + 4 references + permissions + child roles), got %d: %v", len(sqls), sqls)
	}

	find := func(substrs ...string) string {
		t.Helper()
		for _, sql := range sqls {
			matched := true
			for _, want := range substrs {
				if !strings.Contains(sql, want) {
					matched = false
					break
				}
			}
			if matched {
				return sql
			}
		}
		t.Fatalf("no statement matched %v in %v", substrs, sqls)
		return ""
	}

	roleSoftDelete := find(`UPDATE "roles" SET`, `"deleted_at"`)
	if !strings.Contains(roleSoftDelete, `WHERE id = $`) {
		t.Fatalf("role soft delete must target id: %q", roleSoftDelete)
	}
	find(`UPDATE "role_bindings" SET`, `"revoked_at"`, `role_id = $`, `revoked_at IS NULL`)
	find(`UPDATE "group_role_bindings" SET`, `"revoked_at"`, `role_id = $`, `revoked_at IS NULL`)
	find(`UPDATE "role_delegations" SET`, `"revoked_at"`, `role_id = $`, `SELECT id FROM role_bindings`)
	find(`DELETE FROM "role_exclusions"`, `role_a_id = $`, `role_b_id = $`)
	find(`UPDATE "roles" SET`, `"parent_id"`, `WHERE parent_id = $`)
	find(`DELETE FROM "role_permissions"`, `role_id = $`)
}
