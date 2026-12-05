package scim_test

import (
	"net/http"
	"testing"
)

// PATCH remove 只作用于当前组，不能连带撤销同一用户在其他组的成员关系。
func TestSCIMPatchRemoveStaysInGroup(t *testing.T) {
	router, token := newSCIMRouter(t)
	user := createSCIMUser(t, router, token, "scope-user", "ext-scope-user")
	createGroup := func(name, extID string) string {
		t.Helper()
		w := request(router, http.MethodPost, "/scim/v2/Groups", token,
			`{"displayName":"`+name+`","externalId":"`+extID+`","members":[{"value":"`+user.ID+`","type":"User"}]}`)
		if w.Code != http.StatusCreated {
			t.Fatalf("create %s: status=%d body=%s", name, w.Code, w.Body.String())
		}
		var created struct {
			ID string `json:"id"`
		}
		decodeJSON(t, w.Body.String(), &created)
		return created.ID
	}
	first := createGroup("scope-a", "ext-scope-a")
	second := createGroup("scope-b", "ext-scope-b")

	w := request(router, http.MethodPatch, "/scim/v2/Groups/"+first, token,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"`+user.ID+`\"]"}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("patch: status=%d body=%s", w.Code, w.Body.String())
	}
	memberCount := func(groupID string) int {
		t.Helper()
		got := request(router, http.MethodGet, "/scim/v2/Groups/"+groupID, token, "")
		if got.Code != http.StatusOK {
			t.Fatalf("get group: status=%d body=%s", got.Code, got.Body.String())
		}
		var resource struct {
			Members []struct{ Value string `json:"value"` } `json:"members"`
		}
		decodeJSON(t, got.Body.String(), &resource)
		return len(resource.Members)
	}
	if n := memberCount(first); n != 0 {
		t.Fatalf("removed group still has %d members", n)
	}
	if n := memberCount(second); n != 1 {
		t.Fatalf("other group must keep its member, got %d", n)
	}
}
