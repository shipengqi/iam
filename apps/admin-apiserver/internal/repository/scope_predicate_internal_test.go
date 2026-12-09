package repository

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func dryStore(t *testing.T) *db.Store {
	t.Helper()
	gdb, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}), &gorm.Config{
		DryRun:               true,
		DisableAutomaticPing: true,
		Logger:               logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	return db.New(gdb)
}

func selectSQL(q *gorm.DB) string {
	return q.Find(&[]domain.User{}).Statement.SQL.String()
}

// ListScoped, CountScoped and Export all go through memberQuery, so list,
// count and export cannot disagree on either the org predicate or the active
// membership rule (D1).
func TestMemberQueryUsesOnePredicate(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_pred")
	cases := []struct {
		name   string
		scope  datascope.Scope
		orgID  string
		search string
		status string
		want   []string
		avoid  []string
		err    error
	}{
		{
			name:  "tenant wide without org filter sees all accounts",
			scope: datascope.Scope{TenantWide: true},
			avoid: []string{"user_orgs", "org_id IN"},
		},
		{
			name:  "tenant wide with org filter joins membership",
			scope: datascope.Scope{TenantWide: true},
			orgID: "org_a",
			want:  []string{"JOIN user_orgs m", "m.ended_at IS NULL", "m.org_id = "},
		},
		{
			name:  "org scope joins membership once",
			scope: datascope.Scope{Orgs: map[string]bool{"org_a": true, "org_b": true}},
			want:  []string{"JOIN user_orgs m", "m.ended_at IS NULL", "m.org_id IN ("},
		},
		{
			name:  "org scope narrowed to an allowed org",
			scope: datascope.Scope{Orgs: map[string]bool{"org_a": true}},
			orgID: "org_a",
			want:  []string{"m.ended_at IS NULL", "m.org_id = "},
		},
		{
			name:   "search and disabled status narrow the same predicate",
			scope:  datascope.Scope{TenantWide: true},
			search: " alice ",
			status: "disabled",
			want:   []string{"users.display_name LIKE", "users.account_status ="},
		},
		{name: "empty scope", scope: datascope.Scope{}, err: ErrNotFound},
		{name: "org outside scope", scope: datascope.Scope{Orgs: map[string]bool{"org_a": true}}, orgID: "org_b", err: ErrNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, err := memberQuery(ctx, dryStore(t), tc.scope, tc.orgID, tc.search, tc.status)
			if !errors.Is(err, tc.err) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if tc.err != nil {
				return
			}
			sql := selectSQL(q)
			for _, want := range tc.want {
				if !strings.Contains(sql, want) {
					t.Fatalf("SQL %q missing %q", sql, want)
				}
			}
			for _, avoid := range tc.avoid {
				if strings.Contains(sql, avoid) {
					t.Fatalf("SQL %q must not contain %q", sql, avoid)
				}
			}
			if strings.Count(sql, "ended_at IS NULL") > 1 {
				t.Fatalf("active membership rule duplicated: %q", sql)
			}
		})
	}
}

func TestActiveMembershipUsesSamePredicate(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_pred")
	q, err := activeMembership(ctx, dryStore(t), datascope.Scope{Orgs: map[string]bool{"org_a": true}})
	if err != nil {
		t.Fatal(err)
	}
	sql := q.Find(&[]domain.UserOrg{}).Statement.SQL.String()
	for _, want := range []string{"SELECT 1 FROM \"user_orgs\"", "user_orgs.ended_at IS NULL", "user_orgs.org_id IN ("} {
		if !strings.Contains(sql, want) {
			t.Fatalf("SQL %q missing %q", sql, want)
		}
	}
	if _, err := activeMembership(ctx, dryStore(t), datascope.Scope{}); !errors.Is(err, datascope.ErrNoRows) {
		t.Fatalf("empty scope must return the shared sentinel: %v", err)
	}
}

// Empty scope contracts: ListScoped/CountScoped/GetScoped map the shared
// sentinel to ErrNotFound (404 at the HTTP boundary), while
// MembershipsInScope/RolesInScope map it to an empty slice. The latter are
// projections for a user already returned by a list, so there is no single
// row whose absence could justify a 404.
func TestEmptyScopeMapping(t *testing.T) {
	if err := mapNoRows(datascope.ErrNoRows); !errors.Is(err, ErrNotFound) {
		t.Fatalf("single-row reads must map to ErrNotFound: %v", err)
	}
	other := errors.New("other")
	if err := mapNoRows(other); !errors.Is(err, other) {
		t.Fatalf("unrelated errors must pass through: %v", err)
	}
	if err := mapNoRows(nil); err != nil {
		t.Fatalf("nil must pass through: %v", err)
	}
}
