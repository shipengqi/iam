package gdpr_test

import (
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/gdpr"
)

// CORE-03 回归（真实 schema）：组关系必须从 scim_group_members 按 member_id 读取，
// 只导出 User 成员，不能把同租户其他用户或嵌套组也算进个人数据。
func TestExportGroupMembershipsFromRealSchema(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := gdpr.NewGormStore(db.New(gdb))

	group := domain.SCIMGroup{ID: tid + "_g1", TenantID: tid, DisplayName: "engineering"}
	if err := gdb.Create(&group).Error; err != nil {
		t.Fatal(err)
	}
	nested := domain.SCIMGroup{ID: tid + "_g2", TenantID: tid, DisplayName: "nested"}
	if err := gdb.Create(&nested).Error; err != nil {
		t.Fatal(err)
	}
	members := []domain.SCIMGroupMember{
		{TenantID: tid, GroupID: group.ID, MemberID: uid, MemberType: "User"},
		{TenantID: tid, GroupID: group.ID, MemberID: tid + "_u_other", MemberType: "User"},
		{TenantID: tid, GroupID: group.ID, MemberID: nested.ID, MemberType: "Group"},
	}
	if err := gdb.Create(&members).Error; err != nil {
		t.Fatal(err)
	}

	data, err := store.Export(ctx, tid, uid)
	if err != nil {
		t.Fatal(err)
	}
	if len(data.GroupMemberships) != 1 {
		t.Fatalf("组关系导出应只含本人一条, got %+v", data.GroupMemberships)
	}
	got := data.GroupMemberships[0]
	if got.GroupID != group.ID || got.MemberType != "User" || got.CreatedAt.IsZero() {
		t.Fatalf("组关系导出内容错误: %+v", got)
	}
}
