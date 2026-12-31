package repository_test

import (
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/uow"

	"gorm.io/gorm"
)

func TestB3RepositoryWritesCannotCommitWithoutEvent(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	rbac := repository.NewGormRBACRepository(store)
	orgs := repository.NewGormOrgRepository(store)
	users := repository.NewGormUserRepository(store)
	role := domain.Role{ID: "r", TenantID: tid, Code: "reader", Name: "reader", ScopeType: domain.ScopeTenant}
	if err := rbac.CreateRole(ctx, &role); err != nil {
		t.Fatal(err)
	}
	abac := service.NewABACService(repository.NewGormABACPolicyStore(store))
	policy, err := abac.Create(ctx, service.ABACPolicyInput{
		Name: "Original", Effect: "allow", Resource: "/orders", Action: "get",
	})
	if err != nil {
		t.Fatal(err)
	}
	var before domain.Tenant
	if err := gdb.First(&before, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	var events int64
	gdb.Model(&uow.Outbox{}).Where("tenant_id = ?", tid).Count(&events)
	injected := errors.New("outbox persistence unavailable")
	gdb.Callback().Create().Before("gorm:create").Register("b3-event-failure", func(tx *gorm.DB) {
		if tx.Statement.Table == "outbox_events" {
			tx.AddError(injected)
		}
	})
	t.Cleanup(func() { gdb.Callback().Create().Remove("b3-event-failure") })
	if _, err := abac.Create(ctx, service.ABACPolicyInput{
		Name: "Uncommitted", Effect: "deny", Resource: "/orders", Action: "get",
	}); !errors.Is(err, injected) {
		t.Fatalf("ABAC create result %v", err)
	}
	if _, err := abac.Update(ctx, policy.ID, service.ABACPolicyInput{
		Name: "Uncommitted", Effect: "deny", Resource: "/orders", Action: "get",
	}); !errors.Is(err, injected) {
		t.Fatalf("ABAC update result %v", err)
	}
	if err := abac.Delete(ctx, policy.ID); !errors.Is(err, injected) {
		t.Fatalf("ABAC delete result %v", err)
	}
	currentPolicy, err := abac.Get(ctx, policy.ID)
	if err != nil || currentPolicy.Name != "Original" || currentPolicy.Effect != "allow" {
		t.Fatalf("ABAC write committed without outbox: policy=%+v err=%v", currentPolicy, err)
	}
	policies, total, err := abac.List(ctx, "", 0, 50)
	if err != nil || total != 1 || len(policies) != 1 {
		t.Fatalf("ABAC create survived outbox failure: total=%d policies=%v err=%v", total, policies, err)
	}
	if err := rbac.DeleteRole(ctx, "r"); !errors.Is(err, injected) {
		t.Fatalf("delete result %v", err)
	}
	var afterRole domain.Role
	if err := gdb.First(&afterRole, "id = ?", "r").Error; err != nil {
		t.Fatal("role deleted before event persisted")
	}
	if err := orgs.Create(ctx, &domain.Org{ID: "o", TenantID: tid, Code: "o", Name: "o", Path: "/o"}); !errors.Is(err, injected) {
		t.Fatalf("create result %v", err)
	}
	var count int64
	gdb.Model(&domain.Org{}).Where("tenant_id = ?", tid).Count(&count)
	if count != 0 {
		t.Fatal("org created before event persisted")
	}
	user, err := users.GetByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	cv := user.CredentialVersion
	user.PasswordHash = "new-password-hash"
	if err := users.Update(ctx, user); !errors.Is(err, injected) {
		t.Fatalf("user update result %v", err)
	}
	current, err := users.GetByID(ctx, uid)
	if err != nil || current.CredentialVersion != cv || current.PasswordHash == "new-password-hash" {
		t.Fatal("credential half-commit")
	}
	if err := users.Delete(ctx, uid); !errors.Is(err, injected) {
		t.Fatalf("user delete result %v", err)
	}
	if _, err := users.GetByID(ctx, uid); err != nil {
		t.Fatalf("user deleted before event persisted: %v", err)
	}
	tenants := repository.NewGormTenantRepository(store)
	before.Status = domain.AccountSuspended
	if err := tenants.Update(ctx, &before); !errors.Is(err, injected) {
		t.Fatalf("tenant update result %v", err)
	}
	var after domain.Tenant
	if err := gdb.First(&after, "id = ?", tid).Error; err != nil || after.Status == domain.AccountSuspended || after.PolicyVersion != before.PolicyVersion {
		t.Fatal("tenant half-commit")
	}
	var n int64
	gdb.Model(&uow.Outbox{}).Where("tenant_id = ?", tid).Count(&n)
	if n != events {
		t.Fatal("failed writes left durable facts")
	}
}

func TestB3OrgMoveCompoundRollbackAndReplay(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	ctx = domain.WithUser(ctx, uid)
	store := db.New(gdb)
	repo := repository.NewGormOrgRepository(store)
	svc := service.NewOrgService(repo, uow.New(store), testsupport.TenantWideScope{})
	for _, o := range []domain.Org{{ID: "A", TenantID: tid, Code: "A", Name: "A", Path: "/A"}, {ID: "B", TenantID: tid, Code: "B", Name: "B", Path: "/B"}, {ID: "C", TenantID: tid, Code: "C", Name: "C", ParentID: "A", Path: "/A/C"}, {ID: "D", TenantID: tid, Code: "D", Name: "D", ParentID: "C", Path: "/A/C/D"}} {
		if err := repo.Create(ctx, &o); err != nil {
			t.Fatal(err)
		}
	}
	var before domain.Tenant
	gdb.First(&before, "id = ?", tid)
	injected := errors.New("second move update failed")
	gdb.Callback().Update().Before("gorm:update").Register("b3-move-fail", func(tx *gorm.DB) {
		if tx.Statement.Table == "orgs" {
			if _, ok := tx.Statement.Dest.(map[string]any); ok {
				if m := tx.Statement.Dest.(map[string]any); m["parent_id"] != nil {
					tx.AddError(injected)
				}
			}
		}
	})
	ctx = uow.WithOperationID(ctx, "move-same-request")
	if _, err := svc.Move(ctx, "C", "B"); !errors.Is(err, injected) {
		t.Fatalf("move failure %v", err)
	}
	gdb.Callback().Update().Remove("b3-move-fail")
	var c, d domain.Org
	gdb.First(&c, "id = ?", "C")
	gdb.First(&d, "id = ?", "D")
	if c.ParentID != "A" || c.Path != "/A/C" || d.Path != "/A/C/D" {
		t.Fatal("partial subtree move")
	}
	var after domain.Tenant
	gdb.First(&after, "id = ?", tid)
	if after.PolicyVersion != before.PolicyVersion {
		t.Fatal("failed move advanced authority")
	}
	moved, err := svc.Move(ctx, "C", "B")
	if err != nil || moved.Path != "/B/C" {
		t.Fatalf("move retry: %v", err)
	}
	gdb.First(&after, "id = ?", tid)
	version := after.PolicyVersion
	again, err := svc.Move(ctx, "C", "B")
	if err != nil || again.Path != moved.Path || !again.UpdatedAt.Equal(moved.UpdatedAt) {
		t.Fatal("committed result not recovered")
	}
	gdb.First(&after, "id = ?", tid)
	if after.PolicyVersion != version {
		t.Fatal("replay changed policy version")
	}
	if _, err := svc.Move(ctx, "C", "A"); err == nil {
		t.Fatal("changed intent reused result")
	}
}

func TestB3PersistentOwnedFieldsAndSoftDelete(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	repo := repository.NewGormOrgRepository(store)
	o := domain.Org{ID: "org", TenantID: tid, Code: "original", Name: "Original", Path: "/org", CreatedAt: time.Now().UTC()}
	if err := repo.Create(ctx, &o); err != nil {
		t.Fatal(err)
	}
	original := o.CreatedAt
	o.Name = "Updated"
	o.CreatedAt = time.Unix(1, 0)
	if err := repo.Update(ctx, &o); err != nil {
		t.Fatal(err)
	}
	current, err := repo.GetByID(ctx, o.ID)
	if err != nil || current.Name != "Updated" || current.CreatedAt.Unix() != original.Unix() {
		t.Fatal("owned field update changed creation time")
	}
	if err := repo.Delete(ctx, o.ID); err != nil {
		t.Fatal(err)
	}
	var stored domain.Org
	if err := gdb.Unscoped().First(&stored, "id = ?", o.ID).Error; err != nil || !stored.DeletedAt.Valid {
		t.Fatal("organization physically deleted")
	}
	if err := repository.NewGormUserRepository(store).Delete(ctx, uid); err != nil {
		t.Fatal(err)
	}
	var user domain.User
	if err := gdb.Unscoped().First(&user, "id = ?", uid).Error; err != nil || !user.DeletedAt.Valid {
		t.Fatal("user physically deleted")
	}
	if err := repository.NewGormTenantRepository(store).Delete(ctx, tid); err != nil {
		t.Fatal(err)
	}
	var tenant domain.Tenant
	if err := gdb.Unscoped().First(&tenant, "id = ?", tid).Error; err != nil || !tenant.DeletedAt.Valid {
		t.Fatal("tenant physically deleted")
	}
}
