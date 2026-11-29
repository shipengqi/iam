package scim_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

// TestSCIMStartIndexPaging 守护 SCIM 1 基 startIndex 的换算：
// startIndex=2&count=1 必须返回第 2 个资源，且 totalResults 是全集数量。
func TestSCIMStartIndexPaging(t *testing.T) {
	router, token := newSCIMRouter(t)
	for i := 1; i <= 3; i++ {
		body := fmt.Sprintf(`{
			"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
			"userName":"page%d@example.com",
			"password":"Passw0rd!2026",
			"displayName":"Page %d",
			"emails":[{"value":"page%d@example.com","primary":true}]
		}`, i, i, i)
		w := request(router, http.MethodPost, "/scim/v2/Users", token, body)
		if w.Code != http.StatusCreated {
			t.Fatalf("create user %d: status=%d body=%s", i, w.Code, w.Body.String())
		}
	}

	w := request(router, http.MethodGet, "/scim/v2/Users?startIndex=2&count=1", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("list: status=%d body=%s", w.Code, w.Body.String())
	}
	var list struct {
		TotalResults int              `json:"totalResults"`
		StartIndex   int              `json:"startIndex"`
		ItemsPerPage int              `json:"itemsPerPage"`
		Resources    []map[string]any `json:"Resources"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 3 {
		t.Fatalf("totalResults = %d, want 3", list.TotalResults)
	}
	if list.StartIndex != 2 || list.ItemsPerPage != 1 {
		t.Fatalf("startIndex/itemsPerPage = %d/%d, want 2/1", list.StartIndex, list.ItemsPerPage)
	}
	if len(list.Resources) != 1 {
		t.Fatalf("Resources len = %d, want 1", len(list.Resources))
	}
	if got := list.Resources[0]["userName"]; got != "page2@example.com" {
		t.Fatalf("startIndex=2 returned %v, want page2 (1-based off-by-one)", got)
	}
}

// TestSCIMRejectsInvalidStartIndex 守护非法 startIndex 返回 400 而非静默默认。
func TestSCIMRejectsInvalidStartIndex(t *testing.T) {
	router, token := newSCIMRouter(t)
	for _, q := range []string{"startIndex=0", "startIndex=-1", "startIndex=abc"} {
		w := request(router, http.MethodGet, "/scim/v2/Users?"+q, token, "")
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d, want 400; body=%s", q, w.Code, w.Body.String())
		}
	}
}
