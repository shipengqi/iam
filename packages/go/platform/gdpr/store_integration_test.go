package gdpr_test

import (
	"errors"
	"sync"
	"testing"
	"time"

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

// CORE-26 回归（真实 schema）：并发清理器对同一删除请求只能有一个成功，
// 另一个必须按 ErrAlreadyPurged 跳过，不能重复删除或报错中断。
func TestPurgeSerializesConcurrentPurge(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := gdpr.NewGormStore(db.New(gdb))
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM deletion_requests WHERE tenant_id = ?", tid).Error
	})
	now := time.Now().UTC()
	request := domain.DeletionRequest{
		ID: "dr_" + tid, TenantID: tid, UserID: uid,
		RequestedAt: now, RetainUntil: now.Add(-time.Hour), Status: "pending",
	}
	if err := gdb.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- store.Purge(ctx, request)
		}()
	}
	wg.Wait()
	close(errs)
	var purged, already int
	for err := range errs {
		switch {
		case err == nil:
			purged++
		case errors.Is(err, gdpr.ErrAlreadyPurged):
			already++
		default:
			t.Fatalf("concurrent purge error: %v", err)
		}
	}
	if purged != 1 || already != 1 {
		t.Fatalf("concurrent purge results: purged=%d already=%d, want 1/1", purged, already)
	}
}

// 回归（真实 schema）：导出带 oauth_grants 记录的用户必须正确解析空格分隔 scopes，不能 500。
func TestExportOAuthGrantsSpaceSeparatedScopes(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := gdpr.NewGormStore(db.New(gdb))

	if err := gdb.Exec(
		`INSERT INTO oauth_grants (id, tenant_id, user_id, client_id, scopes, granted_at) VALUES (?, ?, ?, ?, ?, ?)`,
		tid+"_og1", tid, uid, "demo-client", "openid profile email", time.Now().UTC(),
	).Error; err != nil {
		t.Fatal(err)
	}
	data, err := store.Export(ctx, tid, uid)
	if err != nil {
		t.Fatalf("export with oauth_grants failed: %v", err)
	}
	if len(data.OAuthGrants) != 1 || len(data.OAuthGrants[0].Scopes) != 3 {
		t.Fatalf("unexpected oauth_grants export: %+v", data.OAuthGrants)
	}
}

// 回归（真实 schema）：硬删用户时必须删除绑定到该用户的 scim_tokens，
// 不能因外键 ON DELETE SET NULL 将其复活为无主全租户有效 Token。
func TestPurgeDeletesUserSCIMTokens(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := gdpr.NewGormStore(db.New(gdb))
	t.Cleanup(func() {
		_ = gdb.Exec("DELETE FROM deletion_requests WHERE tenant_id = ?", tid).Error
		_ = gdb.Exec("DELETE FROM scim_tokens WHERE tenant_id = ?", tid).Error
	})
	tokID := "st_" + tid
	if err := gdb.Exec(
		`INSERT INTO scim_tokens (id, tenant_id, name, token_hash, prefix, user_id, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		tokID, tid, "user-bound", "hash_"+tid, "scim_u", uid, time.Now().UTC(),
	).Error; err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	request := domain.DeletionRequest{
		ID: "dr_scim_" + tid, TenantID: tid, UserID: uid,
		RequestedAt: now, RetainUntil: now.Add(-time.Hour), Status: "pending",
	}
	if err := gdb.Create(&request).Error; err != nil {
		t.Fatal(err)
	}
	if err := store.Purge(ctx, request); err != nil {
		t.Fatalf("purge failed: %v", err)
	}
	var count int64
	if err := gdb.Table("scim_tokens").Where("id = ?", tokID).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("scim_token bound to purged user survived (count=%d)", count)
	}
}
