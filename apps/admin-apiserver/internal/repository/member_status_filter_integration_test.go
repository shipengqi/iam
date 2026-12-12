package repository_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
)

// ADMIN-07: filtering by account status must work against the real schema.
// The previous users.account_status predicate did not exist in any migration,
// so these calls failed with a SQL error (HTTP 500) instead of filtering.
func TestMemberStatusFilterWithRealSQL(t *testing.T) {
	gdb, ctx, tid, _ := dbtest.New(t)
	repo := repository.NewGormMemberRepository(db.New(gdb))

	create := func(id, status string) string {
		u := domain.User{ID: id + tid, TenantID: tid, Username: id + tid, Status: status}
		if err := gdb.Create(&u).Error; err != nil {
			t.Fatalf("create %s user: %v", status, err)
		}
		return u.ID
	}
	active := create("statusActive", domain.AccountActive)
	suspended := create("statusSuspended", domain.AccountSuspended)

	scope := datascope.Scope{TenantID: tid, TenantWide: true, Orgs: map[string]bool{}}
	contains := func(ids []string, want string) bool {
		for _, id := range ids {
			if id == want {
				return true
			}
		}
		return false
	}
	// assert checks both list and count so the two paths cannot disagree.
	assert := func(status string, present, absent []string) {
		t.Helper()
		users, err := repo.ListScoped(ctx, scope, "", "", status, 0, 100)
		if err != nil {
			t.Fatalf("ListScoped(status=%q): %v", status, err)
		}
		total, err := repo.CountScoped(ctx, scope, "", "", status)
		if err != nil {
			t.Fatalf("CountScoped(status=%q): %v", status, err)
		}
		if int(total) != len(users) {
			t.Fatalf("status=%q: count %d disagrees with list %d", status, total, len(users))
		}
		ids := make([]string, 0, len(users))
		for _, u := range users {
			ids = append(ids, u.ID)
		}
		for _, id := range present {
			if !contains(ids, id) {
				t.Fatalf("status=%q: list %v missing %s", status, ids, id)
			}
		}
		for _, id := range absent {
			if contains(ids, id) {
				t.Fatalf("status=%q: list %v must not contain %s", status, ids, id)
			}
		}
	}

	assert("active", []string{active}, []string{suspended})
	assert("suspended", []string{suspended}, []string{active})
	// "disabled" is accepted as the legacy spelling of the suspended state.
	assert("disabled", []string{suspended}, []string{active})
	assert("", []string{active, suspended}, nil)
}
