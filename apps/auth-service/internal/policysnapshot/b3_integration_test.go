package policysnapshot_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"github.com/iam-platform/iam/packages/go/rbac"
	"gorm.io/gorm"
)

func b3Policy(t *testing.T) (*gorm.DB, context.Context, string, string, *db.Store) {
	t.Helper()
	gdb, ctx, tid, uid := dbtest.New(t)
	store := db.New(gdb)
	for _, row := range []any{
		&domain.Org{ID: "A", TenantID: tid, Code: "A", Name: "A", Path: "/A", Status: "active"},
		&domain.Org{ID: "B", TenantID: tid, Code: "B", Name: "B", Path: "/B", Status: "active"},
		&domain.Role{ID: "reader", TenantID: tid, Code: "reader", Name: "Reader", ScopeType: domain.ScopeOrganization},
		&domain.Permission{ID: "read", TenantID: tid, Code: "/resource", Resource: "/resource", Action: "get"},
		&domain.RolePermission{TenantID: tid, RoleID: "reader", PermissionID: "read"},
		&domain.UserOrg{ID: "memberA", TenantID: tid, UserID: uid, OrgID: "A", Status: domain.MembershipActive},
		&domain.UserOrg{ID: "memberB", TenantID: tid, UserID: uid, OrgID: "B", Status: domain.MembershipActive},
		&domain.RoleBinding{ID: "grantA", TenantID: tid, UserID: uid, RoleID: "reader", OrgID: "A", SourceType: domain.BindingMembership, MembershipID: ptrB3("memberA")},
		&domain.RoleBinding{ID: "grantB", TenantID: tid, UserID: uid, RoleID: "reader", OrgID: "B", SourceType: domain.BindingMembership, MembershipID: ptrB3("memberB")},
	} {
		if err := gdb.Create(row).Error; err != nil {
			t.Fatal(err)
		}
	}
	return gdb, ctx, tid, uid, store
}
func ptrB3(v string) *string { return &v }

func TestB3TwoSnapshotsImmediateRevocationWithoutMessages(t *testing.T) {
	gdb, ctx, tid, uid, store := b3Policy(t)
	replicas := []*policysnapshot.Snapshot{policysnapshot.NewWithStore(policysnapshot.NewGormSource(store), time.Hour), policysnapshot.NewWithStore(policysnapshot.NewGormSource(store), time.Hour)}
	check := func(org string, want bool) {
		t.Helper()
		for i, s := range replicas {
			allow, err := s.Check(ctx, tid, uid, org, "/resource", "get", nil)
			if err != nil || allow != want {
				t.Fatalf("replica %d org %s allowed=%v err=%v", i, org, allow, err)
			}
		}
	}
	check("A", true)
	check("B", true)
	if err := membership.New(store).Transition(ctx, uid, "memberA", domain.MembershipSuspended); err != nil {
		t.Fatal(err)
	}
	check("A", false)
	check("B", true)
	if err := membership.New(store).Transition(ctx, uid, "memberA", domain.MembershipActive); err != nil {
		t.Fatal(err)
	}
	check("A", true)
	if err := membership.New(store).Transition(ctx, uid, "memberA", domain.MembershipEnded); err != nil {
		t.Fatal(err)
	}
	check("A", false)
	check("B", true)
	if err := uow.New(store).Change(ctx, "role.permission.revoke", []string{"reader"}, func(ctx context.Context) error {
		q, _ := db.QueryTenant(ctx, store)
		return q.Where("role_id = ?", "reader").Delete(&domain.RolePermission{}).Error
	}); err != nil {
		t.Fatal(err)
	}
	check("B", false)
	var user domain.User
	if err := gdb.First(&user, "id = ?", uid).Error; err != nil || user.CredentialVersion != 1 {
		t.Fatal("organization revocation changed shared credentials")
	}
	// Fail the primary version lookup even though both caches are fresh.
	injected := errors.New("primary unavailable")
	if err := gdb.Callback().Query().Before("gorm:query").Register("b3-version-down", func(tx *gorm.DB) {
		if tx.Statement.Table == "tenants" {
			tx.AddError(injected)
		}
	}); err != nil {
		t.Fatal(err)
	}
	for _, s := range replicas {
		_, err := s.Check(ctx, tid, uid, "B", "/resource", "get", nil)
		var api *response.APIError
		if !errors.As(err, &api) || api.HTTPStatus != 503 {
			t.Fatalf("version failure must be 503: %v", err)
		}
	}
	gdb.Callback().Query().Remove("b3-version-down")
	// Advance version but make new snapshot data unavailable. Old permission data
	// cannot be used to produce an allow or an ordinary permission denial.
	if err := uow.New(store).Change(ctx, "restore.permission", nil, func(ctx context.Context) error {
		q, _ := db.QueryTenant(ctx, store)
		return q.Create(&domain.RolePermission{TenantID: tid, RoleID: "reader", PermissionID: "read"}).Error
	}); err != nil {
		t.Fatal(err)
	}
	gdb.Callback().Query().Before("gorm:query").Register("b3-load-down", func(tx *gorm.DB) {
		if tx.Statement.Table == "role_bindings" {
			tx.AddError(injected)
		}
	})
	for _, s := range replicas {
		_, err := s.Check(ctx, tid, uid, "B", "/resource", "get", nil)
		var api *response.APIError
		if !errors.As(err, &api) || api.HTTPStatus != 503 {
			t.Fatal("new snapshot failure must be 503")
		}
	}
	gdb.Callback().Query().Remove("b3-load-down")
	check("B", true)
}

func TestB3SnapshotVersionAndDataShareConsistentView(t *testing.T) {
	gdb, ctx, tid, _, store := b3Policy(t)
	source := policysnapshot.NewGormSource(store)
	var old domain.Tenant
	if err := gdb.First(&old, "id = ?", tid).Error; err != nil {
		t.Fatal(err)
	}
	var once atomic.Bool
	if err := gdb.Callback().Query().After("gorm:query").Register("b3-concurrent-writer", func(tx *gorm.DB) {
		if tx.Statement.Table == "tenants" && once.CompareAndSwap(false, true) {
			if err := uow.New(store).Change(ctx, "concurrent.revoke", nil, func(ctx context.Context) error {
				q, _ := db.QueryTenant(ctx, store)
				return q.Model(&domain.RoleBinding{}).Where("id = ?", "grantA").Update("revoked_at", time.Now().UTC()).Error
			}); err != nil {
				tx.AddError(err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	view, err := source.LoadSnapshot(ctx, tid)
	gdb.Callback().Query().Remove("b3-concurrent-writer")
	if err != nil {
		t.Fatal(err)
	}
	if view.Version != old.PolicyVersion || len(view.Bindings) != 2 {
		t.Fatalf("mixed snapshot version=%d bindings=%d", view.Version, len(view.Bindings))
	}
	current, err := source.LoadSnapshot(ctx, tid)
	if err != nil {
		t.Fatal(err)
	}
	if current.Version != old.PolicyVersion+1 || len(current.Bindings) != 1 {
		t.Fatal("fresh snapshot did not read committed version and binding")
	}
}

func TestB3CachedBindingExpiresWithoutVersionChange(t *testing.T) {
	gdb, ctx, tid, uid, store := b3Policy(t)
	expiry := time.Now().UTC().Add(300 * time.Millisecond)
	if err := gdb.Model(&domain.RoleBinding{}).Where("tenant_id = ? AND id = ?", tid, "grantA").Update("expires_at", expiry).Error; err != nil {
		t.Fatal(err)
	}
	en := rbac.NewWithTTL(policysnapshot.NewGormSource(store), time.Hour)
	allowed, err := en.CheckInOrg(ctx, tid, uid, "A", "/resource", "get")
	if err != nil || !allowed {
		t.Fatal("grant was not initially valid")
	}
	time.Sleep(time.Until(expiry) + 20*time.Millisecond)
	allowed, err = en.CheckInOrg(ctx, tid, uid, "A", "/resource", "get")
	if err != nil || allowed {
		t.Fatal("cached grant extended expiration")
	}
}
