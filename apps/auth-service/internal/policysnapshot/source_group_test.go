package policysnapshot

import (
	"testing"
	"time"

	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

func TestDedupeBindingsMergesUserAndGroupSources(t *testing.T) {
	expiry := time.Now().UTC().Add(time.Hour)
	in := []iamrbac.RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "reader", ExpiresAt: &expiry},
		{TenantID: "t1", Subject: "u1", Role: "reader", ExpiresAt: &expiry},
		{TenantID: "t1", Subject: "u1", Role: "writer"},
		{TenantID: "t1", Subject: "u2", Role: "reader"},
	}
	got := dedupeBindings(in)
	if len(got) != 3 {
		t.Fatalf("deduped = %+v, want 3 bindings", got)
	}
}
