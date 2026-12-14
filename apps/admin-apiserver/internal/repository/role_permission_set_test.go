package repository_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

type setPermissionScopes struct{ management, grant bool }

func (s *setPermissionScopes) ResolveContext(ctx context.Context, resource, action string) (datascope.Scope, error) {
	allowed := s.grant
	if resource == "role-permission:update" {
		allowed = s.management
	}
	return datascope.Scope{TenantWide: allowed}, nil
}
func (s *setPermissionScopes) Resolve(ctx context.Context, subject, resource, action string) (datascope.Scope, error) {
	return s.ResolveContext(ctx, resource, action)
}

func TestRolePermissionSetAtomicConflictAndReplay(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	repo := repository.NewGormRBACRepository(db.New(gdb))
	for _, row := range []any{
		&domain.Role{ID: "set-role", TenantID: tid, Code: "set-role", Name: "Set role", ScopeType: domain.ScopeTenant},
		&domain.Permission{ID: "a", TenantID: tid, Code: "a", Resource: "/a", Action: "get", Effect: "allow"},
		&domain.Permission{ID: "b", TenantID: tid, Code: "b", Resource: "/b", Action: "get", Effect: "allow"},
		&domain.RolePermission{TenantID: tid, RoleID: "set-role", PermissionID: "a"},
	} {
		if err := gdb.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	scopes := &setPermissionScopes{management: true, grant: true}
	svc := service.NewRBACAdminService(repo, repository.NewGormUserRepository(db.New(gdb)), repository.NewGormOrgRepository(db.New(gdb)), scopes, testsupport.NoopDelegationCatalog{})
	save := func(ctx context.Context, current, target []string) (service.RolePermissionsResult, error) {
		return svc.SetRolePermissions(ctx, "set-role", service.RolePermissionsInput{CurrentPermissionIDs: current, PermissionIDs: target})
	}
	state := func() ([]string, int64, int64, int64) {
		t.Helper()
		var ids []string
		var tenant domain.Tenant
		var events, receipts int64
		if err := gdb.Model(&domain.RolePermission{}).Where("tenant_id = ? AND role_id = ?", tid, "set-role").Order("permission_id").Pluck("permission_id", &ids).Error; err != nil {
			t.Fatal(err)
		}
		if err := gdb.First(&tenant, "id = ?", tid).Error; err != nil {
			t.Fatal(err)
		}
		gdb.Model(&uow.Outbox{}).Where("tenant_id = ?", tid).Count(&events)
		gdb.Model(&uow.Operation{}).Where("tenant_id = ?", tid).Count(&receipts)
		return ids, tenant.PolicyVersion, events, receipts
	}
	assertCode := func(err error, code string) {
		t.Helper()
		var api *response.APIError
		if !errors.As(err, &api) || string(api.Code) != code {
			t.Fatalf("want %s, got %v", code, err)
		}
	}
	_, version, events, _ := state()
	opctx := uow.WithOperationID(ctx, "set-1")
	injected := errors.New("cannot persist outbox")
	if err := gdb.Callback().Create().Before("gorm:create").Register("set-outbox-fail", func(tx *gorm.DB) {
		if tx.Statement.Table == "outbox_events" {
			tx.AddError(injected)
		}
	}); err != nil {
		t.Fatal(err)
	}
	_, err := save(opctx, []string{"a"}, []string{"b"})
	gdb.Callback().Create().Remove("set-outbox-fail")
	if !errors.Is(err, injected) {
		t.Fatal(err)
	}
	ids, v, e, receipts := state()
	if !slices.Equal(ids, []string{"a"}) || v != version || e != events || receipts != 0 {
		t.Fatal("failed save partially committed")
	}
	scopes.grant = false
	_, err = save(ctx, []string{"a"}, []string{"b"})
	assertCode(err, string(response.CodeForbidden))
	scopes.grant = true
	result, err := save(opctx, []string{"a"}, []string{" b ", "b"})
	if err != nil || !slices.Equal(result.PermissionIDs, []string{"b"}) || result.PolicyVersion != version+1 {
		t.Fatalf("save: %+v %v", result, err)
	}
	again, err := save(opctx, []string{"a"}, []string{"b"})
	if err != nil || again.PolicyVersion != result.PolicyVersion {
		t.Fatalf("replay: %+v %v", again, err)
	}
	_, _, e, receipts = state()
	// One policy change commits two durable outbox facts: the policy hint and
	// the audit fact. The replay must add neither.
	if e != events+2 || receipts != 1 {
		t.Fatal("replay duplicated durable facts")
	}
	_, err = save(opctx, []string{"b"}, []string{})
	if !errors.Is(err, uow.ErrOperationConflict) {
		t.Fatal("operation key accepted different intent")
	}
	_, err = save(ctx, []string{"a"}, []string{"a"})
	assertCode(err, string(response.CodeConflict))
	noop, err := save(ctx, []string{"a"}, []string{"b"})
	if err != nil || noop.PolicyVersion != result.PolicyVersion {
		t.Fatal("same target advanced policy")
	}
	_, err = save(ctx, []string{"b"}, []string{"foreign"})
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing permission: %v", err)
	}
	scopes.management = false
	_, err = save(opctx, []string{"a"}, []string{"b"})
	assertCode(err, string(response.CodeForbidden))
	scopes.management, scopes.grant = true, false
	removed, err := save(ctx, []string{"b"}, []string{})
	if err != nil || len(removed.PermissionIDs) != 0 || removed.PolicyVersion != result.PolicyVersion+1 {
		t.Fatalf("revoke without business grant: %+v %v", removed, err)
	}
	_, err = svc.SetRolePermissions(ctx, "set-role", service.RolePermissionsInput{})
	assertCode(err, string(response.CodeValidation))
	// Both writers use the same empty baseline; tenant/role locks serialize them.
	scopes.grant = true
	start := make(chan struct{})
	outcomes := make(chan error, 2)
	var wg sync.WaitGroup
	for _, id := range []string{"a", "b"} {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			<-start
			_, err := save(ctx, []string{}, []string{id})
			outcomes <- err
		}(id)
	}
	close(start)
	wg.Wait()
	close(outcomes)
	successes, conflicts := 0, 0
	for err := range outcomes {
		if err == nil {
			successes++
		} else {
			assertCode(err, string(response.CodeConflict))
			conflicts++
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("concurrent saves: %d successes, %d conflicts", successes, conflicts)
	}
}

func TestRolePermissionSetRejectsCrossTenantReferences(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	foreignDB, _, foreignTenant, _ := dbtest.New(t)
	for _, row := range []any{
		&domain.Role{ID: "foreign-role", TenantID: foreignTenant, Code: "foreign", Name: "Foreign", ScopeType: domain.ScopeTenant},
		&domain.Permission{ID: "foreign-permission", TenantID: foreignTenant, Code: "foreign", Resource: "/foreign", Action: "get", Effect: "allow"},
	} {
		if err := foreignDB.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := gdb.Create(&domain.Role{ID: "local-role", TenantID: tid, Code: "local", Name: "Local", ScopeType: domain.ScopeTenant}).Error; err != nil {
		t.Fatal(err)
	}
	repo := repository.NewGormRBACRepository(db.New(gdb))
	authorize := func(context.Context, []string, []string) error { return nil }
	_, _, err := repo.SetRolePermissions(ctx, tid, "foreign-role", []string{}, []string{}, authorize)
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("foreign role: %v", err)
	}
	_, _, err = repo.SetRolePermissions(ctx, tid, "local-role", []string{}, []string{"foreign-permission"}, authorize)
	var api *response.APIError
	if !errors.As(err, &api) || api.Code != response.CodeValidation {
		t.Fatalf("foreign permission: %v", err)
	}
	// Historical malformed rows must not turn the no-op shortcut into acceptance.
	if err := gdb.Create(&domain.RolePermission{TenantID: tid, RoleID: "local-role", PermissionID: "foreign-permission"}).Error; err != nil {
		t.Fatal(err)
	}
	_, _, err = repo.SetRolePermissions(ctx, tid, "local-role", []string{"foreign-permission"}, []string{"foreign-permission"}, authorize)
	if !errors.As(err, &api) || api.Code != response.CodeValidation {
		t.Fatalf("unchanged foreign permission: %v", err)
	}
	if err := gdb.Where("tenant_id = ?", tid).Delete(&domain.RolePermission{}).Error; err != nil {
		t.Fatal(err)
	}
	var count int64
	gdb.Model(&domain.RolePermission{}).Where("tenant_id = ?", tid).Count(&count)
	if count != 0 {
		t.Fatal("foreign permission committed")
	}
}
