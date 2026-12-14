package groupgrant_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/groupgrant"
)

func member(group, id, kind string) groupgrant.Member {
	return groupgrant.Member{TenantID: "t1", GroupID: group, MemberID: id, MemberType: kind}
}

func TestExpandNestedAndInactiveUsers(t *testing.T) {
	graph := groupgrant.NewGraph([]groupgrant.Member{
		member("g1", "u1", "User"), member("g1", "g2", "Group"),
		member("g2", "u2", "User"), member("g2", "u3", "User"),
	}, []string{"u1", "u2"})
	got, err := (groupgrant.Expander{}).Expand(context.Background(), "t1", graph, []groupgrant.Binding{
		{TenantID: "t1", GroupID: "g1", RoleCode: "reader"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Subject != "u1" || got[1].Subject != "u2" {
		t.Fatalf("bindings = %+v, want active u1/u2", got)
	}
	for _, b := range got {
		if b.Role != "reader" || b.OrgID != "" || b.Inherit || b.TenantID != "t1" {
			t.Fatalf("binding must be tenant-level reader: %+v", b)
		}
	}
}

func TestExpandBlocksDirectAndIndirectCycles(t *testing.T) {
	graph := groupgrant.NewGraph([]groupgrant.Member{
		member("g1", "g1", "Group"), member("g1", "g2", "Group"),
		member("g2", "g1", "Group"), member("g2", "u1", "User"),
	}, []string{"u1"})
	got, err := (groupgrant.Expander{}).Expand(context.Background(), "t1", graph, []groupgrant.Binding{
		{TenantID: "t1", GroupID: "g1", RoleCode: "reader"},
	}, "")
	if err != nil {
		t.Fatalf("cycles must be skipped, not fail: %v", err)
	}
	if len(got) != 1 || got[0].Subject != "u1" {
		t.Fatalf("bindings = %+v, want single u1", got)
	}
}

func TestExpandDepthLimitFailsClosed(t *testing.T) {
	members := make([]groupgrant.Member, 0, 12)
	for i := 0; i < 11; i++ {
		members = append(members, member("g"+string(rune('a'+i)), "g"+string(rune('a'+i+1)), "Group"))
	}
	members = append(members, member("g"+string(rune('a'+11)), "u1", "User"))
	_, err := (groupgrant.Expander{}).Expand(context.Background(), "t1",
		groupgrant.NewGraph(members, []string{"u1"}),
		[]groupgrant.Binding{{TenantID: "t1", GroupID: "ga", RoleCode: "reader"}}, "")
	if !errors.Is(err, groupgrant.ErrDepthExceeded) {
		t.Fatalf("depth error = %v, want ErrDepthExceeded", err)
	}
}

func TestExpandDedupAndFilter(t *testing.T) {
	now := time.Now().UTC()
	expired := now.Add(-time.Minute)
	future := now.Add(time.Minute)
	crossTenant := member("g1", "u9", "User")
	crossTenant.TenantID = "t2"
	graph := groupgrant.NewGraph([]groupgrant.Member{
		member("g1", "u1", "User"), member("g2", "u1", "User"),
		member("g1", "g2", "Group"), crossTenant,
	}, []string{"u1", "u9"})
	got, err := (groupgrant.Expander{Now: func() time.Time { return now }}).Expand(
		context.Background(), "t1", graph, []groupgrant.Binding{
			{TenantID: "t1", GroupID: "g1", RoleCode: "reader", ExpiresAt: &future},
			{TenantID: "t1", GroupID: "g2", RoleCode: "reader", ExpiresAt: &future},
			{TenantID: "t1", GroupID: "g1", RoleCode: "writer"},
			{TenantID: "t1", GroupID: "g1", RoleCode: "gone", ExpiresAt: &expired},
			{TenantID: "t2", GroupID: "g1", RoleCode: "other"},
		}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("bindings = %+v, want reader + writer for u1 only", got)
	}
	if got[0].Role != "reader" || got[1].Role != "writer" {
		t.Fatalf("roles = %s/%s", got[0].Role, got[1].Role)
	}
}

func TestExpandOnlyRequestedSubject(t *testing.T) {
	graph := groupgrant.NewGraph([]groupgrant.Member{
		member("g1", "u1", "User"), member("g1", "g2", "Group"),
		member("g2", "u2", "User"),
	}, []string{"u1", "u2"})
	got, err := (groupgrant.Expander{}).Expand(context.Background(), "t1", graph, []groupgrant.Binding{
		{TenantID: "t1", GroupID: "g1", RoleCode: "reader"},
	}, "u2")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Subject != "u2" {
		t.Fatalf("bindings = %+v, want only u2", got)
	}
}
