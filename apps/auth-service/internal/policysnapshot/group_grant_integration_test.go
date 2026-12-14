package policysnapshot_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

// 来源隔离：撤销用户直绑不应影响组来源权限；逐条撤销组绑定后必须立即拒绝。
func TestGroupGrantSourceIsolation(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	for _, row := range []any{
		&domain.Role{ID: "reader", TenantID: tid, Code: "reader", Name: "Reader", ScopeType: domain.ScopeTenant},
		&domain.Permission{ID: "read", TenantID: tid, Code: "/resource", Resource: "/resource", Action: "get"},
		&domain.RolePermission{TenantID: tid, RoleID: "reader", PermissionID: "read"},
		&domain.RoleBinding{ID: "direct", TenantID: tid, UserID: uid, RoleID: "reader", SourceType: domain.BindingTenant},
	} {
		if err := gdb.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, groupID := range []string{"g1", "g2"} {
		for _, row := range []any{
			&domain.SCIMGroup{TenantID: tid, ID: groupID, DisplayName: groupID, Version: 1},
			&domain.SCIMGroupMember{TenantID: tid, GroupID: groupID, MemberID: uid, MemberType: "User"},
			&domain.GroupRoleBinding{ID: "grant_" + groupID, TenantID: tid, GroupID: groupID, RoleID: "reader"},
		} {
			if err := gdb.Create(row).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	snap := policysnapshot.NewWithStore(policysnapshot.NewGormSource(store), time.Hour)
	check := func(want bool, stage string) {
		t.Helper()
		allowed, err := snap.Check(ctx, tid, uid, "", "/resource", "get", nil)
		if err != nil || allowed != want {
			t.Fatalf("%s: allowed=%v err=%v, want %v", stage, allowed, err, want)
		}
	}
	check(true, "initial")
	revoke := func(table, id string) {
		t.Helper()
		err := uow.New(store).Change(ctx, "test.grant.revoke", []string{id}, func(ctx context.Context) error {
			q, err := db.QueryTenant(ctx, store)
			if err != nil {
				return err
			}
			return q.Model(&struct{}{}).Table(table).Where("id = ?", id).Update("revoked_at", time.Now().UTC()).Error
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	revoke("role_bindings", "direct")
	check(true, "after direct binding revocation")
	revoke("group_role_bindings", "grant_g1")
	check(true, "after first group binding revocation")
	revoke("group_role_bindings", "grant_g2")
	check(false, "after all group bindings revoked")
}

type failingGrants struct{ err error }

func (f failingGrants) Load(context.Context, string) ([]iamrbac.RoleBinding, error) {
	return nil, f.err
}

func TestGroupGrantReadPathAndImmediateRevocation(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	group := "g_" + tid
	for _, row := range []any{
		&domain.Role{ID: "reader", TenantID: tid, Code: "reader", Name: "Reader", ScopeType: domain.ScopeTenant},
		&domain.Permission{ID: "read", TenantID: tid, Code: "/resource", Resource: "/resource", Action: "get"},
		&domain.RolePermission{TenantID: tid, RoleID: "reader", PermissionID: "read"},
		&domain.SCIMGroup{TenantID: tid, ID: group, DisplayName: "Readers", Version: 1},
		&domain.SCIMGroupMember{TenantID: tid, GroupID: group, MemberID: uid, MemberType: "User"},
		&domain.GroupRoleBinding{ID: "grant", TenantID: tid, GroupID: group, RoleID: "reader"},
	} {
		if err := gdb.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}

	snap := policysnapshot.NewWithStore(policysnapshot.NewGormSource(store), time.Hour)
	allowed, err := snap.Check(ctx, tid, uid, "", "/resource", "get", nil)
	if err != nil || !allowed {
		t.Fatalf("group-derived reader should allow GET /resource: allowed=%v err=%v", allowed, err)
	}

	// 移除组成员必须与策略版本递增同事务，下一次判定就要拒绝。
	err = uow.New(store).Change(ctx, "test.group.member.remove", []string{group}, func(ctx context.Context) error {
		q, err := db.QueryTenant(ctx, store)
		if err != nil {
			return err
		}
		return q.Where("group_id = ? AND member_id = ?", group, uid).Delete(&domain.SCIMGroupMember{}).Error
	})
	if err != nil {
		t.Fatal(err)
	}
	allowed, err = snap.Check(ctx, tid, uid, "", "/resource", "get", nil)
	if err != nil || allowed {
		t.Fatalf("removed member must be denied: allowed=%v err=%v", allowed, err)
	}

	// 组来源加载失败不能沿用旧快照。
	failed := errors.New("grant source unavailable")
	source := policysnapshot.NewGormSourceWithGrants(store, failingGrants{err: failed})
	if _, err := source.LoadRoleBindings(ctx, tid); !errors.Is(err, failed) {
		t.Fatalf("grant load failure = %v, want %v", err, failed)
	}
}
