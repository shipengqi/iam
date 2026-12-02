package datascope_test

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func dryDB(t *testing.T) *gorm.DB {
	t.Helper()
	gdb, err := gorm.Open(postgres.New(postgres.Config{DSN: "host=127.0.0.1 user=test dbname=test sslmode=disable"}), &gorm.Config{
		DryRun:               true,
		DisableAutomaticPing: true,
		Logger:               logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatal(err)
	}
	return gdb.Session(&gorm.Session{NewDB: true})
}

// The four repository shapes differ only in the org column and whether the
// membership relation is joined at the call site. The rule itself is shared.
func TestScopePredicateShapes(t *testing.T) {
	shapes := []struct {
		name       string
		orgColumn  string
		membership string
	}{
		{"list/count", "m.org_id", "m"},
		{"get exists", "user_orgs.org_id", "user_orgs"},
		{"memberships", "user_orgs.org_id", "user_orgs"},
		{"roles", "role_bindings.org_id", ""},
	}
	scopes := []struct {
		name     string
		scope    datascope.Scope
		want     []string
		avoid    []string
		wantVars []any
	}{
		{"tenant wide", datascope.Scope{TenantWide: true}, nil, []string{"IN ("}, nil},
		{"org set", datascope.Scope{Orgs: map[string]bool{"org_a": true, "org_b": true}}, []string{"org_id IN ("}, nil, []any{"org_a", "org_b"}},
	}
	for _, shape := range shapes {
		for _, sc := range scopes {
			t.Run(shape.name+"/"+sc.name, func(t *testing.T) {
				q, err := datascope.ScopePredicate(dryDB(t).Table("t"), sc.scope, shape.orgColumn, shape.membership)
				if err != nil {
					t.Fatal(err)
				}
				stmt := q.Find(&struct{}{}).Statement
				sql := stmt.SQL.String()
				for _, want := range sc.want {
					if !strings.Contains(sql, want) {
						t.Fatalf("SQL %q missing %q", sql, want)
					}
				}
				for _, avoid := range sc.avoid {
					if strings.Contains(sql, avoid) {
						t.Fatalf("SQL %q must not contain %q", sql, avoid)
					}
				}
				if len(sc.wantVars) > 0 {
					vars := make([]string, 0, len(stmt.Vars))
					for _, v := range stmt.Vars {
						vars = append(vars, fmt.Sprint(v))
					}
					if len(vars) != len(sc.wantVars) {
						t.Fatalf("SQL %q vars = %v, want %v", sql, vars, sc.wantVars)
					}
					sort.Strings(vars)
					for i, want := range sc.wantVars {
						if vars[i] != fmt.Sprint(want) {
							t.Fatalf("SQL %q vars = %v, want %v", sql, vars, sc.wantVars)
						}
					}
				}
				if shape.membership == "" && strings.Contains(sql, "ended_at IS NULL") {
					t.Fatalf("no membership relation joined: %q", sql)
				}
				if shape.membership != "" && !strings.Contains(sql, shape.membership+".ended_at IS NULL") {
					t.Fatalf("active membership rule missing: %q", sql)
				}
			})
		}
	}
}

// Property: every shape fails closed on an empty scope, and no scope can
// produce an unrestricted query by omitting the org ids.
func TestScopePredicateEmptyFailsClosed(t *testing.T) {
	shapes := [][2]string{{"m.org_id", "m"}, {"user_orgs.org_id", "user_orgs"}, {"role_bindings.org_id", ""}}
	for _, shape := range shapes {
		q, err := datascope.ScopePredicate(dryDB(t).Table("t"), datascope.Scope{}, shape[0], shape[1])
		if !errors.Is(err, datascope.ErrNoRows) || q != nil {
			t.Fatalf("empty scope must return ErrNoRows, got %v / %v", q, err)
		}
		q, err = datascope.ScopePredicate(dryDB(t).Table("t"), datascope.Scope{Orgs: map[string]bool{}}, shape[0], shape[1])
		if !errors.Is(err, datascope.ErrNoRows) || q != nil {
			t.Fatalf("empty org set must return ErrNoRows, got %v / %v", q, err)
		}
		if _, err := datascope.ScopePredicate(dryDB(t).Table("t"), datascope.Scope{Orgs: map[string]bool{"o": true}}, "org_id; DROP", ""); !errors.Is(err, datascope.ErrInvalidPredicate) {
			t.Fatalf("non-identifier column must be rejected: %v", err)
		}
	}
}
