package repository

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
)

// renderedMemberQuery renders memberQuery in dry-run mode so the status
// predicate can be inspected without a database.
func renderedMemberQuery(t *testing.T, status string) (string, []any) {
	t.Helper()
	ctx := domain.WithTenant(context.Background(), "t_status")
	q, err := memberQuery(ctx, dryStore(t), datascope.Scope{TenantWide: true}, "", "", status)
	if err != nil {
		t.Fatalf("memberQuery(status=%q): %v", status, err)
	}
	stmt := q.Find(&[]domain.User{}).Statement
	return stmt.SQL.String(), stmt.Vars
}

func containsVar(vars []any, want string) bool {
	for _, v := range vars {
		if s, ok := v.(string); ok && s == want {
			return true
		}
	}
	return false
}

// ADMIN-07 regression: the account-status filter must target users.status, the
// column declared by domain.User.Status. users.account_status exists in no
// migration, so the previous predicate made GET /api/v1/users?status=... and
// GET /api/v1/orgs/:id/users?status=... fail with HTTP 500.
func TestMemberQueryStatusFilterTargetsUsersStatusColumn(t *testing.T) {
	cases := []struct {
		name       string
		status     string
		wantValue  string
		wantFilter bool
	}{
		{name: "active", status: "active", wantValue: domain.AccountActive, wantFilter: true},
		{name: "suspended", status: "suspended", wantValue: domain.AccountSuspended, wantFilter: true},
		// The public API keeps accepting the pre-000016 "disabled" spelling,
		// which the schema folded into the suspended state.
		{name: "disabled folds onto suspended", status: "disabled", wantValue: domain.AccountSuspended, wantFilter: true},
		{name: "empty status adds no predicate", status: "", wantFilter: false},
		{name: "unknown status adds no predicate", status: "bogus", wantFilter: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sql, vars := renderedMemberQuery(t, tc.status)
			if strings.Contains(sql, "account_status") {
				t.Fatalf("SQL references nonexistent users.account_status: %q", sql)
			}
			if got := strings.Contains(sql, "users.status ="); got != tc.wantFilter {
				t.Fatalf("users.status predicate present = %v, want %v: %q", got, tc.wantFilter, sql)
			}
			if tc.wantFilter && !containsVar(vars, tc.wantValue) {
				t.Fatalf("bound values %v missing %q", vars, tc.wantValue)
			}
		})
	}
}

// The status filter must not leak into the tenant-wide path as a join or a
// second predicate: filtering by status is orthogonal to data scope.
func TestMemberQueryStatusFilterKeepsTenantWideShape(t *testing.T) {
	sql, _ := renderedMemberQuery(t, "active")
	for _, avoid := range []string{"user_orgs", "account_status"} {
		if strings.Contains(sql, avoid) {
			t.Fatalf("tenant-wide status filter must not introduce %q: %q", avoid, sql)
		}
	}
	if strings.Count(sql, "users.status =") != 1 {
		t.Fatalf("status predicate must appear exactly once: %q", sql)
	}
}
