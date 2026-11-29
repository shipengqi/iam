package scim_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func httptestRequestWithHeader(method, path, token, body, key, value string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/scim+json")
	req.Header.Set(key, value)
	return req
}

func httptestServe(router http.Handler, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func decodeJSON(t *testing.T, raw string, dst any) {
	t.Helper()
	if err := json.Unmarshal([]byte(raw), dst); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
}

func createSCIMUser(t *testing.T, router http.Handler, token, userName, externalID string) scimUserFixture {
	t.Helper()
	body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"` + userName + `","externalId":"` + externalID +
		`","password":"Passw0rd!2026","displayName":"` + userName + ` Demo","name":{"givenName":"` + userName + `","familyName":"Demo"},"emails":[{"value":"` + userName + `@example.com","type":"work","primary":true}]}`
	w := request(router, http.MethodPost, "/scim/v2/Users", token, body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create user: status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	decodeJSON(t, w.Body.String(), &created)
	if created.ID == "" || w.Header().Get("Location") != "/scim/v2/Users/"+created.ID {
		t.Fatalf("bad Location/ID: %+v %q", created, w.Header().Get("Location"))
	}
	return scimUserFixture{ID: created.ID, UserName: userName}
}

type scimUserFixture struct {
	ID       string
	UserName string
}

func TestSCIMStandardUserResource(t *testing.T) {
	router, token := newSCIMRouter(t)
	user := createSCIMUser(t, router, token, "alice", "ext-alice")
	w := request(router, http.MethodGet, "/scim/v2/Users/"+user.ID, token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("get: status=%d body=%s", w.Code, w.Body.String())
	}
	var resource struct {
		Schemas    []string `json:"schemas"`
		ExternalID string   `json:"externalId"`
		Name       struct {
			GivenName  string `json:"givenName"`
			FamilyName string `json:"familyName"`
		} `json:"name"`
		Emails []struct {
			Value   string `json:"value"`
			Primary bool   `json:"primary"`
			Type    string `json:"type"`
		} `json:"emails"`
		Active bool `json:"active"`
		Meta   struct {
			ResourceType string `json:"resourceType"`
			Location     string `json:"location"`
			Created      string `json:"created"`
			LastModified string `json:"lastModified"`
			Version      string `json:"version"`
		} `json:"meta"`
	}
	decodeJSON(t, w.Body.String(), &resource)
	if len(resource.Schemas) != 1 || resource.Schemas[0] != "urn:ietf:params:scim:schemas:core:2.0:User" {
		t.Fatalf("schemas: %+v", resource.Schemas)
	}
	if resource.ExternalID != "ext-alice" || resource.Name.GivenName != "alice" || resource.Name.FamilyName != "Demo" {
		t.Fatalf("externalId/name: %+v", resource)
	}
	if len(resource.Emails) != 1 || !resource.Emails[0].Primary || resource.Emails[0].Type != "work" {
		t.Fatalf("emails: %+v", resource.Emails)
	}
	if !resource.Active || resource.Meta.ResourceType != "User" || resource.Meta.Created == "" || resource.Meta.LastModified == "" || resource.Meta.Version != `"1"` {
		t.Fatalf("meta: %+v", resource.Meta)
	}
	if w.Header().Get("ETag") != `"1"` || w.Header().Get("Content-Type") != "application/scim+json" {
		t.Fatalf("headers: %v", w.Header())
	}
}

func TestSCIMStandardFilterAndProjection(t *testing.T) {
	router, token := newSCIMRouter(t)
	createSCIMUser(t, router, token, "alice", "ext-alice")
	createSCIMUser(t, router, token, "bob", "ext-bob")

	cases := []struct {
		query  string
		want   string
		absent string
		total  int
	}{
		{"filter=" + url.QueryEscape(`userName eq "bob"`), "bob", "alice", 1},
		{"filter=" + url.QueryEscape(`userName co "li"`), "alice", "bob", 1},
		{"filter=" + url.QueryEscape(`(userName sw "a") and (active eq true)`), "alice", "bob", 1},
		{"filter=" + url.QueryEscape(`emails.value eq "alice@example.com"`), "alice", "bob", 1},
		{"filter=" + url.QueryEscape(`externalId pr`), "alice", "", 2},
	}
	for _, tc := range cases {
		w := request(router, http.MethodGet, "/scim/v2/Users?"+tc.query, token, "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", tc.query, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s: missing %s in %s", tc.query, tc.want, w.Body.String())
		}
		if tc.absent != "" && strings.Contains(w.Body.String(), tc.absent) {
			t.Fatalf("%s: unexpected %s in %s", tc.query, tc.absent, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"totalResults":`+strconv.Itoa(tc.total)) {
			t.Fatalf("%s: bad totalResults: %s", tc.query, w.Body.String())
		}
	}

	w := request(router, http.MethodGet, "/scim/v2/Users?attributes=userName,displayName", token, "")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"emails"`) || !strings.Contains(w.Body.String(), `"userName"`) {
		t.Fatalf("attributes: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodGet, "/scim/v2/Users?excludedAttributes=emails", token, "")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"emails"`) {
		t.Fatalf("excludedAttributes: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`userName gte "a"`), token, "")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"scimType":"invalidFilter"`) {
		t.Fatalf("invalid filter: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestSCIMStandardUserPUTAndIfMatch(t *testing.T) {
	router, token := newSCIMRouter(t)
	user := createSCIMUser(t, router, token, "carol", "ext-carol")
	w := request(router, http.MethodGet, "/scim/v2/Users/"+user.ID, token, "")
	if w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	etag := w.Header().Get("ETag")

	body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"carol","externalId":"ext-carol","displayName":"Carol Changed","active":true,"emails":[{"value":"carol@example.com","primary":true}],"password":"NewPassw0rd!2026"}`
	req := httptestRequestWithHeader(http.MethodPut, "/scim/v2/Users/"+user.ID, token, body, "If-Match", `"999"`)
	w = httptestServe(router, req)
	if w.Code != http.StatusPreconditionFailed || !strings.Contains(w.Body.String(), `"scimType":"invalidVers"`) {
		t.Fatalf("If-Match: status=%d body=%s", w.Code, w.Body.String())
	}

	req = httptestRequestWithHeader(http.MethodPut, "/scim/v2/Users/"+user.ID, token, body, "If-Match", etag)
	w = httptestServe(router, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Carol Changed") {
		t.Fatalf("PUT: status=%d body=%s", w.Code, w.Body.String())
	}
	// ETag 现在来自 users.version：PUT 可能执行多次 UserService 写（Update / 改绑邮箱 / 改密），
	// 每次都推进版本，因此只断言「推进了」且 meta.version 与 ETag 一致，不锁死具体数字。
	newETag := w.Header().Get("ETag")
	if newETag == "" || newETag == etag {
		t.Fatalf("PUT must advance ETag: before=%s after=%s", etag, newETag)
	}
	var updated struct {
		Meta struct {
			Version string `json:"version"`
		} `json:"meta"`
	}
	decodeJSON(t, w.Body.String(), &updated)
	if updated.Meta.Version != newETag {
		t.Fatalf("meta.version=%s != ETag=%s", updated.Meta.Version, newETag)
	}
}

func TestSCIMStandardGroupsAndNesting(t *testing.T) {
	router, token := newSCIMRouter(t)
	alice := createSCIMUser(t, router, token, "alice", "ext-alice")
	bob := createSCIMUser(t, router, token, "bob", "ext-bob")

	createGroup := func(name, externalID, members string) string {
		t.Helper()
		body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"` + name + `","externalId":"` + externalID + `","members":[` + members + `]}`
		w := request(router, http.MethodPost, "/scim/v2/Groups", token, body)
		if w.Code != http.StatusCreated {
			t.Fatalf("create group %s: status=%d body=%s", name, w.Code, w.Body.String())
		}
		var created struct {
			ID string `json:"id"`
		}
		decodeJSON(t, w.Body.String(), &created)
		return created.ID
	}

	parent := createGroup("研发部", "ext-parent", `{"value":"`+alice.ID+`","type":"User"}`)
	child := createGroup("后端组", "ext-child", `{"value":"`+bob.ID+`","type":"User"}`)
	w := request(router, http.MethodPatch, "/scim/v2/Groups/"+parent, token,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"add","path":"members","value":{"value":"`+child+`","type":"Group"}}]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("add nested group: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodGet, "/scim/v2/Groups/"+parent, token, "")
	if w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	var group struct {
		ExternalID string `json:"externalId"`
		Members    []struct {
			Value   string `json:"value"`
			Ref     string `json:"$ref"`
			Type    string `json:"type"`
			Display string `json:"display"`
		} `json:"members"`
		Meta struct {
			Version string `json:"version"`
		} `json:"meta"`
	}
	decodeJSON(t, w.Body.String(), &group)
	if group.ExternalID != "ext-parent" || len(group.Members) != 2 {
		t.Fatalf("group: %+v", group)
	}
	foundUser, foundGroup := false, false
	for _, m := range group.Members {
		if m.Type == "User" && m.Value == alice.ID && m.Ref == "/scim/v2/Users/"+alice.ID && m.Display != "" {
			foundUser = true
		}
		if m.Type == "Group" && m.Value == child && m.Ref == "/scim/v2/Groups/"+child {
			foundGroup = true
		}
	}
	if !foundUser || !foundGroup {
		t.Fatalf("members: %+v", group.Members)
	}

	w = request(router, http.MethodGet, "/scim/v2/Groups?filter="+url.QueryEscape(`displayName eq "后端组"`), token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), child) || strings.Contains(w.Body.String(), parent) {
		t.Fatalf("group filter: status=%d body=%s", w.Code, w.Body.String())
	}

	w = request(router, http.MethodPatch, "/scim/v2/Groups/"+parent, token,
		`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"`+alice.ID+`\"]"}]}`)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), alice.ID) {
		t.Fatalf("remove member: status=%d body=%s", w.Code, w.Body.String())
	}

	w = request(router, http.MethodPut, "/scim/v2/Groups/"+parent, token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"研发二部","members":[{"value":"`+bob.ID+`","type":"User"}]}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "研发二部") || strings.Contains(w.Body.String(), child) {
		t.Fatalf("PUT group: status=%d body=%s", w.Code, w.Body.String())
	}

	w = request(router, http.MethodDelete, "/scim/v2/Groups/"+child, token, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete child: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodGet, "/scim/v2/Groups/"+parent, token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("parent after child delete: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestSCIMStandardErrorsAndDiscovery(t *testing.T) {
	router, token := newSCIMRouter(t)
	w := request(router, http.MethodGet, "/scim/v2/ServiceProviderConfig", token, "")
	var spc struct {
		Patch struct {
			Supported bool `json:"supported"`
		} `json:"patch"`
		ETag struct {
			Supported bool `json:"supported"`
		} `json:"etag"`
		Bulk struct {
			Supported bool `json:"supported"`
		} `json:"bulk"`
		Sort struct {
			Supported bool `json:"supported"`
		} `json:"sort"`
		Filter struct {
			Supported bool `json:"supported"`
		} `json:"filter"`
	}
	decodeJSON(t, w.Body.String(), &spc)
	if !spc.Patch.Supported || !spc.ETag.Supported || !spc.Filter.Supported || spc.Bulk.Supported || !spc.Sort.Supported {
		t.Fatalf("ServiceProviderConfig: %+v", spc)
	}

	w = request(router, http.MethodGet, "/scim/v2/Schemas", token, "")
	if !strings.Contains(w.Body.String(), `"externalId"`) || !strings.Contains(w.Body.String(), `"subAttributes"`) {
		t.Fatalf("Schemas incomplete: %s", w.Body.String())
	}

	w = request(router, http.MethodPost, "/scim/v2/Groups", token, `{"displayName":""}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"scimType":"invalidValue"`) {
		t.Fatalf("validation error: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodGet, "/scim/v2/Users/does-not-exist", token, "")
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `"scimType":"noTarget"`) {
		t.Fatalf("not found error: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodPatch, "/scim/v2/Users/does-not-exist", token,
		`{"Operations":[{"op":"replace","path":"bogus","value":"x"}]}`)
	if w.Code != http.StatusNotFound {
		t.Fatalf("patch missing: status=%d body=%s", w.Code, w.Body.String())
	}

	w = request(router, http.MethodGet, "/scim/v2/Me", token, "")
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), `"scimType":"noTarget"`) {
		t.Fatalf("/Me: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodPost, "/scim/v2/Bulk", token, `{}`)
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("/Bulk: status=%d body=%s", w.Code, w.Body.String())
	}
}
