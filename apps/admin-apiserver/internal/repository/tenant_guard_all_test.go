package repository_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
)

// TestAllTenantGuardsRejectForeignTenant 覆盖仓储层全部 14 处 tenantForDeclared
// 守卫（写方法与租户参数读方法）：实体/参数租户与 ctx 不一致时必须在触达 DB 前
// 返回 ErrTenantMismatch。此前只有 user create/update 与 scim token create 3 处
// 被反向验证，其余守卫被删也无人报警。
func TestAllTenantGuardsRejectForeignTenant(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "tenant-A")
	foreign := "tenant-B"

	check := func(name string, err error) {
		t.Helper()
		if !errors.Is(err, repository.ErrTenantMismatch) {
			t.Errorf("%s: err = %v, want ErrTenantMismatch", name, err)
		}
	}

	// 每个子用例用独立 store：守卫拒绝时 recordingPool 不应收到任何 SQL，
	// 若守卫被移除则会执行 UPDATE/INSERT 并因记录池行为暴露出来。
	{
		store, _ := newRecordingStore(t, 1)
		r := repository.NewGormUserRepository(store)
		check("users.create", r.Create(ctx, &domain.User{ID: "u1", TenantID: foreign}))
		check("users.update", r.Update(ctx, &domain.User{ID: "u1", TenantID: foreign}))
	}
	{
		store, _ := newRecordingStore(t, 1)
		r := repository.NewGormSCIMTokenRepository(store)
		check("scim_token.create", r.Create(ctx, &domain.SCIMToken{ID: "t1", TenantID: foreign}))
	}
	{
		store, _ := newRecordingStore(t, 1)
		r := repository.NewGormOrgRepository(store, nil)
		check("orgs.create", r.Create(ctx, &domain.Org{ID: "o1", TenantID: foreign}))
		check("orgs.update", r.Update(ctx, &domain.Org{ID: "o1", TenantID: foreign}))
	}
	{
		store, _ := newRecordingStore(t, 1)
		r := repository.NewGormABACPolicyStore(store)
		p := &domain.ABACPolicy{ID: "p1", TenantID: foreign}
		check("abac.create", r.Create(ctx, p))
		check("abac.update", r.Update(ctx, &domain.ABACPolicy{ID: "p1", TenantID: foreign}))
		_, err := r.LoadABACPolicies(ctx, foreign)
		check("abac.load", err)
	}
	{
		store, _ := newRecordingStore(t, 1)
		r := repository.NewGormPolicyStore(store)
		_, err := r.LoadOrgPaths(ctx, foreign)
		check("policy.load_org_paths", err)
		_, err = r.LoadRoleHierarchy(ctx, foreign)
		check("policy.load_role_hierarchy", err)
	}
	{
		store, _ := newRecordingStore(t, 1)
		r := repository.NewGormIdentityProviderRepository(store)
		check("idp.create", r.Create(ctx, &domain.IdentityProvider{ID: "i1", TenantID: foreign}))
	}
	{
		store, _ := newRecordingStore(t, 1)
		r := repository.NewGormSCIMGroupRepository(store)
		g := &domain.SCIMGroup{ID: "g1", TenantID: foreign}
		check("scim_group.create", r.Create(ctx, g))
		check("scim_group.update", r.Update(ctx, &domain.SCIMGroup{ID: "g1", TenantID: foreign}))
	}
	{
		store, _ := newRecordingStore(t, 1)
		r := repository.NewGormSCIMUserExtRepository(store)
		check("scim_user_ext.save", r.Save(ctx, &domain.SCIMUserExt{UserID: "u1", TenantID: foreign}))
	}
}
