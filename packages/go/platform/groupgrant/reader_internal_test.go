package groupgrant

import (
	"strings"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func dryRunGorm(t *testing.T) *gorm.DB {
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

func captureMemberQuery(t *testing.T, subject string) string {
	t.Helper()
	gdb := dryRunGorm(t)
	var captured string
	const name = "groupgrant-member-query-capture"
	if err := gdb.Callback().Query().After("gorm:query").Register(name, func(tx *gorm.DB) {
		captured = tx.Statement.SQL.String()
	}); err != nil {
		t.Fatalf("register capture callback: %v", err)
	}
	defer func() {
		if err := gdb.Callback().Query().Remove(name); err != nil {
			t.Errorf("remove capture callback: %v", err)
		}
	}()
	var members []Member
	_ = buildMemberQuery(gdb, subject).Find(&members).Error
	return captured
}

// CORE-25 回归：成员查询必须 JOIN scim_groups 过滤软删组，并且保留嵌套 Group 边。
func TestBuildMemberQueryFiltersDeletedGroupsAndKeepsGroupEdges(t *testing.T) {
	sql := captureMemberQuery(t, "")
	for _, want := range []string{
		"JOIN scim_groups ON scim_groups.id = scim_group_members.group_id",
		"scim_groups.tenant_id = scim_group_members.tenant_id",
		"scim_groups.deleted_at IS NULL",
	} {
		if !strings.Contains(sql, want) {
			t.Fatalf("member SQL missing %q: %s", want, sql)
		}
	}
	if strings.Contains(sql, "scim_group_members.member_type = ") {
		t.Fatalf("member SQL must not restrict to direct User members only: %s", sql)
	}

	scoped := captureMemberQuery(t, "u1")
	if !strings.Contains(scoped, "scim_group_members.member_type <> ") ||
		!strings.Contains(scoped, "scim_group_members.member_id = ") {
		t.Fatalf("subject-scoped SQL must keep Group edges and narrow User rows: %s", scoped)
	}
}
