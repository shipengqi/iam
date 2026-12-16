package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
)

func assertNotFoundError(t *testing.T, err error) {
	t.Helper()
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeNotFound || apiErr.HTTPStatus != 404 {
		t.Fatalf("err = %v, want NOT_FOUND (404)", err)
	}
}

// --- AppService ---

type errAppRepo struct {
	*memoryAppRepo
	err error
}

func (r errAppRepo) GetByID(context.Context, string) (*domain.App, error) { return nil, r.err }

func TestAppServiceMapsNotFoundTo404(t *testing.T) {
	for _, cause := range []error{repository.ErrNotFound, gorm.ErrRecordNotFound} {
		t.Run(cause.Error(), func(t *testing.T) {
			svc := service.NewAppService(errAppRepo{memoryAppRepo: newMemoryAppRepo(), err: cause})
			ctx := context.Background()

			if _, err := svc.Get(ctx, "app_missing"); err == nil {
				t.Fatal("Get must fail")
			} else {
				assertNotFoundError(t, err)
				if !errors.Is(err, cause) {
					t.Fatalf("Get lost root cause %v: %v", cause, err)
				}
			}
			if _, err := svc.Update(ctx, "app_missing", service.AppUpdateInput{Name: "x"}); err == nil {
				t.Fatal("Update must fail")
			} else {
				assertNotFoundError(t, err)
			}
			if _, err := svc.RotateSecret(ctx, "app_missing"); err == nil {
				t.Fatal("RotateSecret must fail")
			} else {
				assertNotFoundError(t, err)
			}
			if err := svc.Delete(ctx, "app_missing"); err == nil {
				t.Fatal("Delete must fail")
			} else {
				assertNotFoundError(t, err)
			}
		})
	}
}

// --- RBACAdminService ---

type missingBindingRepo struct {
	*stubRBACRepo
}

func (r *missingBindingRepo) GetBinding(context.Context, string) (*domain.RoleBinding, error) {
	return nil, repository.ErrNotFound
}

func TestRBACAdminServiceMapsNotFoundTo404(t *testing.T) {
	svc, _, _, _ := bindingFixture(t)
	ctx := bindingCtx()

	if _, err := svc.UpdateRole(ctx, "missing", service.RoleInput{Code: "x"}); err == nil {
		t.Fatal("UpdateRole must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if err := svc.DeleteRole(ctx, "missing"); err == nil {
		t.Fatal("DeleteRole must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if _, err := svc.CreateRoleExclusion(ctx, "r_missing_a", "r_missing_b"); err == nil {
		t.Fatal("CreateRoleExclusion must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if err := svc.DeleteRoleExclusion(ctx, "missing"); err == nil {
		t.Fatal("DeleteRoleExclusion must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if _, err := svc.CreateBinding(ctx, service.BindingInput{UserID: "missing_user", RoleID: "r1"}); err == nil {
		t.Fatal("missing user binding must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if _, err := svc.CreateBinding(ctx, service.BindingInput{UserID: "u1", RoleID: "r1", OrgID: "missing_org"}); err == nil {
		t.Fatal("missing org binding must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if _, err := svc.CreateBinding(ctx, service.BindingInput{UserID: "u1", RoleID: "missing_role"}); err == nil {
		t.Fatal("missing role binding must fail")
	} else {
		assertNotFoundError(t, err)
	}

	// 服务账号查找失败也必须映射为 404，而不是 500。
	saSvc, _ := svcBindingFixture(t)
	if _, err := saSvc.CreateBinding(ctx, service.BindingInput{UserID: "svc_missing", RoleID: "rt"}); err == nil {
		t.Fatal("missing service account binding must fail")
	} else {
		assertNotFoundError(t, err)
	}

	delSvc := service.NewRBACAdminService(
		&missingBindingRepo{stubRBACRepo: newStubRBACRepo()},
		repository.NewMemoryUserRepository(),
		repository.NewMemoryOrgRepository(),
		testsupport.TenantWideScope{},
		testsupport.NoopDelegationCatalog{},
	)
	if err := delSvc.DeleteBinding(ctx, "missing"); err == nil {
		t.Fatal("DeleteBinding must fail")
	} else {
		assertNotFoundError(t, err)
	}
}

// --- Delegation ---

type bindingLookupRepo struct {
	*stubRBACRepo
	binding    *domain.RoleBinding
	bindingErr error
}

func (r bindingLookupRepo) GetBinding(context.Context, string) (*domain.RoleBinding, error) {
	if r.bindingErr != nil {
		return nil, r.bindingErr
	}
	clone := *r.binding
	return &clone, nil
}

type delegationCatalogStub struct {
	entry     *domain.RoleDelegation
	getErr    error
	createErr error
}

func (c delegationCatalogStub) Create(context.Context, *domain.RoleDelegation) error {
	return c.createErr
}
func (c delegationCatalogStub) Get(context.Context, string) (*domain.RoleDelegation, error) {
	if c.entry != nil {
		return c.entry, nil
	}
	return nil, c.getErr
}
func (c delegationCatalogStub) ForUser(context.Context, string) ([]domain.RoleDelegation, error) {
	return nil, nil
}
func (c delegationCatalogStub) Revoke(context.Context, string) error { return nil }

func TestDelegationServiceMapsNotFoundTo404(t *testing.T) {
	ctx := bindingCtx()
	newSvc := func(repo *bindingLookupRepo, catalog delegationCatalogStub) *service.RBACAdminService {
		return service.NewRBACAdminService(repo, repository.NewMemoryUserRepository(),
			repository.NewMemoryOrgRepository(), testsupport.TenantWideScope{}, catalog)
	}
	newRepo := func() *bindingLookupRepo {
		repo := &bindingLookupRepo{stubRBACRepo: newStubRBACRepo()}
		repo.roles["r1"] = &domain.Role{ID: "r1", TenantID: "t_1", Code: "role1", ScopeType: domain.ScopeTenant}
		return repo
	}

	repo := newRepo()
	repo.bindingErr = repository.ErrNotFound
	svc := newSvc(repo, delegationCatalogStub{})
	if _, err := svc.PublishDelegation(ctx, service.DelegationInput{
		DelegateBindingID: "missing", RoleID: "r1", ScopeType: domain.ScopeTenant,
	}); err == nil {
		t.Fatal("missing source binding must fail")
	} else {
		assertNotFoundError(t, err)
	}

	repo = newRepo()
	repo.binding = &domain.RoleBinding{ID: "b1", TenantID: "t_1", UserID: "operator"}
	svc = newSvc(repo, delegationCatalogStub{})
	if _, err := svc.PublishDelegation(ctx, service.DelegationInput{
		DelegateBindingID: "b1", RoleID: "missing_role", ScopeType: domain.ScopeTenant,
	}); err == nil {
		t.Fatal("missing target role must fail")
	} else {
		assertNotFoundError(t, err)
	}

	repo = newRepo()
	repo.binding = &domain.RoleBinding{ID: "b1", TenantID: "t_1", UserID: "operator"}
	svc = newSvc(repo, delegationCatalogStub{createErr: gorm.ErrRecordNotFound})
	if _, err := svc.PublishDelegation(ctx, service.DelegationInput{
		DelegateBindingID: "b1", RoleID: "r1", ScopeType: domain.ScopeTenant,
	}); err == nil {
		t.Fatal("missing catalog reference must fail")
	} else {
		assertNotFoundError(t, err)
	}

	repo = newRepo()
	svc = newSvc(repo, delegationCatalogStub{getErr: repository.ErrNotFound})
	if err := svc.RevokeDelegation(ctx, "missing"); err == nil {
		t.Fatal("missing delegation must fail")
	} else {
		assertNotFoundError(t, err)
	}
}

// --- ABAC ---

func TestABACServiceMapsNotFoundTo404(t *testing.T) {
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore(), nil)
	ctx := abacCtx()
	if _, err := svc.Get(ctx, "missing"); err == nil {
		t.Fatal("Get must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if _, err := svc.Update(ctx, "missing", service.ABACPolicyInput{
		Effect: "allow", Resource: "/r", Action: "get",
	}); err == nil {
		t.Fatal("Update must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if err := svc.Delete(ctx, "missing"); err == nil {
		t.Fatal("Delete must fail")
	} else {
		assertNotFoundError(t, err)
	}
}

// --- IdP ---

func TestIdPServiceMapsNotFoundTo404(t *testing.T) {
	svc := service.NewIdPService(newMemIDPRepo())
	ctx := idpCtx()
	if _, err := svc.Get(ctx, "missing"); err == nil {
		t.Fatal("Get must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if err := svc.Update(ctx, "missing", service.IdPUpdateInput{Name: "x"}); err == nil {
		t.Fatal("Update without config must fail")
	} else {
		assertNotFoundError(t, err)
	}
	if err := svc.Update(ctx, "missing", service.IdPUpdateInput{Config: json.RawMessage(oidcConfig)}); err == nil {
		t.Fatal("Update with config must fail")
	} else {
		assertNotFoundError(t, err)
	}
}

// --- Tenant ---

type missingTenantRepo struct {
	*memoryTenantRepo
}

func (r missingTenantRepo) Delete(context.Context, string) error { return repository.ErrNotFound }

func TestTenantDeleteMapsNotFoundTo404(t *testing.T) {
	svc := service.NewTenantService(missingTenantRepo{memoryTenantRepo: newMemoryTenantRepo()})
	if err := svc.Delete(context.Background(), "missing"); err == nil {
		t.Fatal("Delete must fail")
	} else {
		assertNotFoundError(t, err)
	}
}

// --- User BindPhone / BindEmail ---

type failingIdentifierRepo struct {
	*repository.MemoryUserRepository
	phoneErr error
	emailErr error
}

func (r failingIdentifierRepo) ExistsByPhone(ctx context.Context, phone string) (bool, error) {
	if r.phoneErr != nil {
		return false, r.phoneErr
	}
	return r.MemoryUserRepository.ExistsByPhone(ctx, phone)
}

func (r failingIdentifierRepo) ExistsByEmail(ctx context.Context, email string) (bool, error) {
	if r.emailErr != nil {
		return false, r.emailErr
	}
	return r.MemoryUserRepository.ExistsByEmail(ctx, email)
}

func TestUserBindHandlesIdentifierLookupErrors(t *testing.T) {
	base := repository.NewMemoryUserRepository()
	ctx := userCtx()
	if err := base.Create(ctx, &domain.User{ID: "u_1", TenantID: "t_1", Username: "u_1"}); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("identifier lookup failed")
	repo := failingIdentifierRepo{MemoryUserRepository: base, phoneErr: injected, emailErr: injected}
	deps := testsupport.UserServiceDeps(repo, repository.NewMemoryOrgRepository(), defaultTenantConfigs{}, testsupport.NewMemberStore(repo))
	svc := service.NewUserService(deps)

	if _, err := svc.BindPhone(ctx, "u_1", "13900000009"); !errors.Is(err, injected) {
		t.Fatalf("BindPhone err = %v, want lookup failure", err)
	}
	if _, err := svc.BindEmail(ctx, "u_1", "new@example.com"); !errors.Is(err, injected) {
		t.Fatalf("BindEmail err = %v, want lookup failure", err)
	}
	stored, err := base.GetByID(ctx, "u_1")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Phone != "" || stored.Email != "" {
		t.Fatalf("failed lookup must not modify identifiers: %+v", stored)
	}
}
