package scim_test

import (
	"net/http"
	"strings"
	"testing"
)

// ADMIN-30：PUT/PATCH 是写操作，响应必须直接返回更新后的资源；
// 不能复用 GET handler 而让 If-None-Match 把成功的写响应变成 304。
func TestSCIMWriteResponsesIgnoreIfNoneMatch(t *testing.T) {
	router, token := newSCIMRouter(t)
	user := createSCIMUser(t, router, token, "inm-user", "ext-inm")

	putUserBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"inm-user","displayName":"INM Updated","emails":[{"value":"inm-user@example.com","primary":true}]}`
	w := httptestServe(router, httptestRequestWithHeader(http.MethodPut, "/scim/v2/Users/"+user.ID, token, putUserBody, "If-None-Match", "*"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "INM Updated") || w.Header().Get("ETag") == "" {
		t.Fatalf("PUT user with If-None-Match: status=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}

	patchUserBody := `{"Operations":[{"op":"replace","path":"displayName","value":"INM Patched"}]}`
	w = httptestServe(router, httptestRequestWithHeader(http.MethodPatch, "/scim/v2/Users/"+user.ID, token, patchUserBody, "If-None-Match", "*"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "INM Patched") || w.Header().Get("ETag") == "" {
		t.Fatalf("PATCH user with If-None-Match: status=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}

	w = request(router, http.MethodPost, "/scim/v2/Groups", token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"INM Group"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group: status=%d body=%s", w.Code, w.Body.String())
	}
	var group struct {
		ID string `json:"id"`
	}
	decodeJSON(t, w.Body.String(), &group)

	putGroupBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"INM Group Updated"}`
	w = httptestServe(router, httptestRequestWithHeader(http.MethodPut, "/scim/v2/Groups/"+group.ID, token, putGroupBody, "If-None-Match", "*"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "INM Group Updated") || w.Header().Get("ETag") == "" {
		t.Fatalf("PUT group with If-None-Match: status=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}

	patchGroupBody := `{"Operations":[{"op":"replace","path":"displayName","value":"INM Group Patched"}]}`
	w = httptestServe(router, httptestRequestWithHeader(http.MethodPatch, "/scim/v2/Groups/"+group.ID, token, patchGroupBody, "If-None-Match", "*"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "INM Group Patched") || w.Header().Get("ETag") == "" {
		t.Fatalf("PATCH group with If-None-Match: status=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}
}
