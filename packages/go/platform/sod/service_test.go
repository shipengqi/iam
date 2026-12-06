package sod_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/sod"
)

func TestNormalizeSortsPairAndRejectsSelf(t *testing.T) {
	rule, err := sod.Normalize(" role_b ", "role_a")
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if rule.RoleA != "role_a" || rule.RoleB != "role_b" {
		t.Fatalf("rule = %+v", rule)
	}
	if _, err := sod.Normalize("role_a", "role_a"); !errors.Is(err, sod.ErrSelfExclusion) {
		t.Fatalf("self exclusion must fail, got %v", err)
	}
}

func TestFindConflictIsDirectionAgnostic(t *testing.T) {
	rules := []sod.Rule{{RoleA: "admin", RoleB: "auditor"}}
	if _, ok := sod.FindConflict("admin", []string{"auditor"}, rules); !ok {
		t.Fatal("admin + auditor must conflict")
	}
	if _, ok := sod.FindConflict("auditor", []string{"admin"}, rules); !ok {
		t.Fatal("reversed pair must conflict")
	}
	if _, ok := sod.FindConflict("viewer", []string{"admin"}, rules); ok {
		t.Fatal("unrelated role must not conflict")
	}
}

func TestNormalizeRulesDeduplicatesAndSorts(t *testing.T) {
	got := sod.NormalizeRules([]sod.Rule{
		{RoleA: "viewer", RoleB: "auditor"},
		{RoleA: "auditor", RoleB: "viewer"},
		{RoleA: "self", RoleB: "self"},
	})
	want := []sod.Rule{{RoleA: "auditor", RoleB: "viewer"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeRules = %+v, want %+v", got, want)
	}
}
