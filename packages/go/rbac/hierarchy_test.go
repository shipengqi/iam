package rbac_test

import (
	"context"
	"math/rand"
	"reflect"
	"strconv"
	"testing"

	"github.com/iam-platform/iam/packages/go/rbac"
)

func TestCompatibleEdges(t *testing.T) {
	cases := []struct {
		name   string
		child  rbac.RoleNode
		parent rbac.RoleNode
		want   bool
	}{
		{"tenant chain", rbac.RoleNode{Code: "child", ScopeType: "tenant"}, rbac.RoleNode{Code: "parent", ScopeType: "tenant"}, true},
		{"org parent unrestricted", rbac.RoleNode{Code: "child", ScopeType: "organization", OrgID: "a"}, rbac.RoleNode{Code: "parent", ScopeType: "organization"}, true},
		{"same org", rbac.RoleNode{Code: "child", ScopeType: "organization", OrgID: "a"}, rbac.RoleNode{Code: "parent", ScopeType: "organization", OrgID: "a"}, true},
		{"different org", rbac.RoleNode{Code: "child", ScopeType: "organization", OrgID: "a"}, rbac.RoleNode{Code: "parent", ScopeType: "organization", OrgID: "b"}, false},
		{"child without org", rbac.RoleNode{Code: "child", ScopeType: "organization"}, rbac.RoleNode{Code: "parent", ScopeType: "organization", OrgID: "b"}, false},
		{"scope escalation", rbac.RoleNode{Code: "child", ScopeType: "organization", OrgID: "a"}, rbac.RoleNode{Code: "parent", ScopeType: "tenant"}, false},
		{"self", rbac.RoleNode{Code: "x", ScopeType: "tenant"}, rbac.RoleNode{Code: "x", ScopeType: "tenant"}, false},
		{"unknown parent", rbac.RoleNode{Code: "child", ScopeType: "tenant"}, rbac.RoleNode{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := rbac.Compatible(tc.child, tc.parent); got != tc.want {
				t.Fatalf("Compatible = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestAncestorsAndCycleShape(t *testing.T) {
	nodes := []rbac.RoleNode{
		{ID: "1", Code: "junior", ParentID: "2", ScopeType: "organization", OrgID: "a"},
		{ID: "2", Code: "manager", ParentID: "3", ScopeType: "organization"},
		{ID: "3", Code: "owner", ScopeType: "organization"},
	}
	h := rbac.NewRoleHierarchy(nodes)
	if got := h.Ancestors("junior"); !reflect.DeepEqual(got, []string{"manager", "owner"}) {
		t.Fatalf("ancestors = %v", got)
	}
	if cycle := h.DetectCycle(); cycle != "" {
		t.Fatalf("acyclic graph reported %q", cycle)
	}

	cyclic := []rbac.RoleNode{
		{ID: "1", Code: "junior", ParentID: "2", ScopeType: "organization"},
		{ID: "2", Code: "manager", ParentID: "1", ScopeType: "organization"},
	}
	want := "junior -> manager -> junior"
	for _, order := range [][]rbac.RoleNode{cyclic, {cyclic[1], cyclic[0]}} {
		if got := rbac.NewRoleHierarchy(order).DetectCycle(); got != want {
			t.Fatalf("cycle = %q, want %q", got, want)
		}
	}
	if got := rbac.NewRoleHierarchy(cyclic).Ancestors("junior"); !reflect.DeepEqual(got, []string{"manager"}) {
		t.Fatalf("cycle traversal must terminate: %v", got)
	}
}

func TestSelfLoopIsReportedAndNotTraversed(t *testing.T) {
	h := rbac.NewRoleHierarchy([]rbac.RoleNode{{ID: "1", Code: "x", ParentID: "1", ScopeType: "tenant"}})
	if got := h.DetectCycle(); got != "x -> x" {
		t.Fatalf("self cycle = %q", got)
	}
	if got := h.Ancestors("x"); len(got) != 0 {
		t.Fatalf("self edge must not grant an ancestor: %v", got)
	}
}

func TestIncompatibleEdgeIsNotTraversable(t *testing.T) {
	h := rbac.NewRoleHierarchy([]rbac.RoleNode{
		{ID: "1", Code: "child", ParentID: "2", ScopeType: "organization", OrgID: "a"},
		{ID: "2", Code: "parent", ParentID: "3", ScopeType: "tenant"},
		{ID: "3", Code: "root", ScopeType: "tenant"},
	})
	if got := h.Ancestors("child"); len(got) != 0 {
		t.Fatalf("incompatible edge must stop the walk: %v", got)
	}
}

// Property: random role chains (with injected cycles) terminate, never repeat
// a role, never contain the starting role, and only follow compatible edges.
func TestHierarchyTraversalProperties(t *testing.T) {
	rng := rand.New(rand.NewSource(20261202))
	for iteration := 0; iteration < 200; iteration++ {
		n := 3 + rng.Intn(8)
		nodes := make([]rbac.RoleNode, 0, n)
		for i := 0; i < n; i++ {
			scope := "tenant"
			org := ""
			if rng.Intn(2) == 0 {
				scope, org = "organization", "org_"+string(rune('a'+rng.Intn(3)))
			}
			nodes = append(nodes, rbac.RoleNode{ID: "r" + strconv.Itoa(i), Code: "r" + strconv.Itoa(i), ScopeType: scope, OrgID: org})
		}
		for i := 0; i < n-1; i++ {
			nodes[i].ParentID = nodes[i+1].ID
		}
		if rng.Intn(2) == 0 {
			nodes[n-1].ParentID = nodes[rng.Intn(n)].ID
		}
		h := rbac.NewRoleHierarchy(nodes)
		shuffled := append([]rbac.RoleNode(nil), nodes...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		if got, want := rbac.NewRoleHierarchy(shuffled).DetectCycle(), h.DetectCycle(); got != want {
			t.Fatalf("cycle shape depends on input order: %q vs %q", got, want)
		}
		for _, start := range nodes {
			seen := map[string]bool{start.Code: true}
			var previous rbac.RoleNode = start
			for _, code := range h.Ancestors(start.Code) {
				if seen[code] {
					t.Fatalf("ancestor %q repeats in %v", code, h.Ancestors(start.Code))
				}
				seen[code] = true
				next, ok := h.Node(code)
				if !ok || !rbac.Compatible(previous, next) {
					t.Fatalf("incompatible ancestor %q of %q", code, start.Code)
				}
				previous = next
			}
		}
	}
}

// The enforcer builds its grouping edges from the same graph; a role bound in
// an org cannot inherit a tenant-scoped role through a dirty edge.
func TestEnforcerRefusesIncompatibleEdge(t *testing.T) {
	store := newStore()
	store.hierarchy = map[string][]rbac.RoleNode{}
	store.policies["t_1"] = append(store.policies["t_1"], rbac.Policy{TenantID: "t_1", Role: "org_parent", Resource: "/secret", Action: "get"})
	store.bindings["t_1"] = append(store.bindings["t_1"], rbac.RoleBinding{TenantID: "t_1", Subject: "u_child", Role: "org_child"})
	store.hierarchy["t_1"] = []rbac.RoleNode{
		{ID: "c", Code: "org_child", ParentID: "p", ScopeType: "organization", OrgID: "a"},
		{ID: "p", Code: "org_parent", ScopeType: "tenant"},
	}
	e := rbac.New(store)
	if ok, err := e.Check(context.Background(), "t_1", "u_child", "/secret", "get"); err != nil || ok {
		t.Fatalf("incompatible inheritance must grant nothing: %v, %v", ok, err)
	}
}
