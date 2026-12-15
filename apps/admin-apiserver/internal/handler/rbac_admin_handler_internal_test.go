package handler

import (
	"encoding/json"
	"testing"

	"github.com/iam-platform/iam/packages/go/domain"
)

func TestRoleListItemAlwaysSerializesPermissionIDs(t *testing.T) {
	raw, err := json.Marshal(roleListItem{
		Role:          domain.Role{ID: "r1", Code: "empty", Name: "Empty"},
		PermissionIDs: []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	ids, ok := body["permission_ids"].([]any)
	if !ok || len(ids) != 0 {
		t.Fatalf("permission_ids = %#v, want empty array", body["permission_ids"])
	}
	if body["id"] != "r1" || body["code"] != "empty" {
		t.Fatalf("role fields changed: %v", body)
	}

	raw, err = json.Marshal(roleListItem{
		Role:          domain.Role{ID: "r1", Code: "admin", PermissionIDs: []string{"p1", "p2"}},
		PermissionIDs: []string{"p1", "p2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	ids, ok = body["permission_ids"].([]any)
	if !ok || len(ids) != 2 || ids[0] != "p1" || ids[1] != "p2" {
		t.Fatalf("permission_ids = %#v, want [p1 p2]", body["permission_ids"])
	}
}
