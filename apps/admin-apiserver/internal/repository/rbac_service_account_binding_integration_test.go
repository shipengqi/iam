package repository_test

import (
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
)

// 机器主体（svc_）不在 users 表，只存在于 apps.service_account_id。绑定写入与
// 分页读都必须按这套身份存储工作：写侧锁 apps（否则 500），读侧 LEFT JOIN
// （否则授权已生效但列表里看不到，也就撤不回来）。
func TestServiceAccountBindingRoundTrip(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	t.Cleanup(func() { _ = gdb.Where("tenant_id = ?", tid).Delete(&domain.App{}).Error })

	const svc = "svc_0123456789abcdef0123456789ab"
	app := domain.App{
		ID: tid + "-svc", TenantID: tid, ClientID: "billing-worker", Name: "Billing Worker",
		ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes: `["client_credentials"]`, Status: domain.AccountActive,
		RedirectURIs: "[]", Scopes: "[]", ResourceAudiences: "[]",
		PostLogoutRedirectURIs: "[]", AllowedOrigins: "[]",
		ServiceAccountID: svc,
	}
	if err := gdb.Create(&app).Error; err != nil {
		t.Fatal(err)
	}
	repo := repository.NewGormRBACRepository(db.New(gdb))
	tenantWide := datascope.Scope{TenantWide: true}
	role := domain.Role{TenantID: tid, Code: "billing-reader", Name: "Billing Reader", ScopeType: domain.ScopeTenant}
	if err := repo.CreateRole(ctx, &role); err != nil {
		t.Fatal(err)
	}

	b := domain.RoleBinding{TenantID: tid, UserID: svc, RoleID: role.ID}
	if err := repo.CreateBinding(ctx, &b); err != nil {
		t.Fatalf("service account binding must be written like any tenant grant: %v", err)
	}
	if b.SourceType != domain.BindingTenant {
		t.Fatalf("service account grant must be an independent tenant grant, got source_type=%q", b.SourceType)
	}
	if b.MembershipID != nil {
		t.Fatalf("service account has no member lifecycle, got membership_id=%v", *b.MembershipID)
	}

	rows, total, err := repo.ListBindingsPage(ctx, "", "", "", tenantWide, 0, 20)
	if err != nil {
		t.Fatalf("paged list must tolerate svc_ subjects: %v", err)
	}
	if total != 1 || len(rows) != 1 || rows[0].ID != b.ID {
		t.Fatalf("service account binding invisible: total=%d rows=%d", total, len(rows))
	}
	rows, total, err = repo.ListBindingsPage(ctx, svc, "", "", tenantWide, 0, 20)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("filter by svc subject: total=%d rows=%d err=%v", total, len(rows), err)
	}
	// 关键词搜索必须命中 app 名称，否则按名字找不到这条授权。
	rows, total, err = repo.ListBindingsPage(ctx, "", "", "Billing Worker", tenantWide, 0, 20)
	if err != nil || total != 1 || len(rows) != 1 {
		t.Fatalf("search by service account name: total=%d rows=%d err=%v", total, len(rows), err)
	}
	if _, _, err := repo.ListBindingsPage(ctx, "", "", "no-such-subject", tenantWide, 0, 20); err != nil {
		t.Fatalf("non-matching search: %v", err)
	}

	// 未知 svc_ 主体是「找不到」而不是 500。
	missing := domain.RoleBinding{TenantID: tid, UserID: "svc_ffffffffffffffffffffffffffff", RoleID: role.ID}
	if err := repo.CreateBinding(ctx, &missing); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("unknown service account must be ErrNotFound, got %v", err)
	}

	// 机器主体没有成员生命周期，组织级授权在写侧就要拒绝。
	orgRole := domain.Role{TenantID: tid, Code: "billing-org", Name: "Billing Org", ScopeType: domain.ScopeOrganization}
	if err := repo.CreateRole(ctx, &orgRole); err != nil {
		t.Fatal(err)
	}
	orgGrant := domain.RoleBinding{TenantID: tid, UserID: svc, RoleID: orgRole.ID, OrgID: tid + "A"}
	if err := repo.CreateBinding(ctx, &orgGrant); err == nil {
		t.Fatal("service account must not hold an organization-scoped grant")
	}
}
