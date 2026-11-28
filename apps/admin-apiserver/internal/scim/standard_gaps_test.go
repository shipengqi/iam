package scim_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

func newBoundSCIMRouter(t *testing.T, userID string) (*scim.Router, string) {
	t.Helper()
	ctx := domain.WithTenant(context.Background(), "t_test")
	userRepo := repository.NewMemoryUserRepository()
	if err := userRepo.Create(ctx, &domain.User{
		ID: userID, TenantID: "t_test", Username: "bound-user", Phone: "13700000001",
		DisplayName: "Bound User", Status: "active", CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	plain := "bound-scim-token"
	sum := sha256.Sum256([]byte(plain))
	tokens := &fakeTokenRepo{token: domain.SCIMToken{
		ID: "t_bound", TenantID: "t_test", Name: "bound", UserID: &userID,
		TokenHash: hex.EncodeToString(sum[:]), CreatedAt: time.Now().UTC(),
	}}
	router := scim.NewRouter(
		service.NewUserService(userRepo, repository.NewMemoryOrgRepository()), userRepo, tokens,
		repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository(),
	)
	return router, plain
}

func TestSCIMSortAndNotFilter(t *testing.T) {
	router, token := newSCIMRouter(t)
	alice := createSCIMUser(t, router, token, "alice", "ext-alice-sort")
	bob := createSCIMUser(t, router, token, "bob", "ext-bob-sort")

	w := request(router, http.MethodGet, "/scim/v2/Users?sortBy=userName&sortOrder=desc", token, "")
	var list struct {
		Resources []struct {
			ID string `json:"id"`
		} `json:"Resources"`
	}
	decodeJSON(t, w.Body.String(), &list)
	if len(list.Resources) < 2 || list.Resources[0].ID != bob.ID || list.Resources[1].ID != alice.ID {
		t.Fatalf("sort desc order = %+v", list.Resources)
	}

	w = request(router, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`not (userName eq "bob")`), token, "")
	decodeJSON(t, w.Body.String(), &list)
	for _, resource := range list.Resources {
		if resource.ID == bob.ID {
			t.Fatal("not filter should exclude bob")
		}
	}

	w = request(router, http.MethodGet, "/scim/v2/Users?sortBy=bogus", token, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid sortBy status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestSCIMIfNoneMatchAndCoreAttrs(t *testing.T) {
	router, token := newSCIMRouter(t)
	w := request(router, http.MethodPost, "/scim/v2/Users", token, `{
		"userName":"core-user","displayName":"Core User","emails":[{"value":"core@example.com","type":"work","primary":true}],
		"profileUrl":"https://example.com/me.png",
		"title":"Engineer","userType":"employee","preferredLanguage":"zh-CN","locale":"zh-CN","timezone":"Asia/Shanghai",
		"password":"Passw0rd!2026"
	}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	decodeJSON(t, w.Body.String(), &created)
	etagValue := w.Header().Get("ETag")
	if etagValue == "" {
		t.Fatal("missing ETag")
	}

	w = httptestServe(router, httptestRequestWithHeader(http.MethodGet, "/scim/v2/Users/"+created.ID, token, "", "If-None-Match", etagValue))
	if w.Code != http.StatusNotModified || w.Header().Get("ETag") != etagValue {
		t.Fatalf("If-None-Match: status=%d etag=%q", w.Code, w.Header().Get("ETag"))
	}

	w = request(router, http.MethodGet, "/scim/v2/Users/"+created.ID, token, "")
	var resource struct {
		ProfileURL        string `json:"profileUrl"`
		Title             string `json:"title"`
		UserType          string `json:"userType"`
		PreferredLanguage string `json:"preferredLanguage"`
		Locale            string `json:"locale"`
		Timezone          string `json:"timezone"`
	}
	decodeJSON(t, w.Body.String(), &resource)
	if resource.ProfileURL != "https://example.com/me.png" || resource.Title != "Engineer" ||
		resource.UserType != "employee" || resource.PreferredLanguage != "zh-CN" ||
		resource.Locale != "zh-CN" || resource.Timezone != "Asia/Shanghai" {
		t.Fatalf("core attrs = %+v", resource)
	}

	// PATCH 后旧 ETag 不再命中 304。
	w = request(router, http.MethodPatch, "/scim/v2/Users/"+created.ID, token,
		`{"Operations":[{"op":"replace","path":"title","value":"Senior Engineer"}]}`)
	if w.Code != http.StatusOK || w.Header().Get("ETag") == etagValue {
		t.Fatalf("patch: status=%d etag=%q body=%s", w.Code, w.Header().Get("ETag"), w.Body.String())
	}
}

func TestSCIMUserGroupsAreReadOnly(t *testing.T) {
	router, token := newSCIMRouter(t)
	user := createSCIMUser(t, router, token, "member", "ext-member-group")
	w := request(router, http.MethodPost, "/scim/v2/Groups", token,
		`{"displayName":"Engineering","members":[{"value":"`+user.ID+`","type":"User"}]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group: status=%d body=%s", w.Code, w.Body.String())
	}
	var group struct {
		ID string `json:"id"`
	}
	decodeJSON(t, w.Body.String(), &group)

	w = request(router, http.MethodGet, "/scim/v2/Users/"+user.ID, token, "")
	var resource struct {
		Groups []struct {
			Value   string `json:"value"`
			Ref     string `json:"$ref"`
			Type    string `json:"type"`
			Display string `json:"display"`
		} `json:"groups"`
	}
	decodeJSON(t, w.Body.String(), &resource)
	if len(resource.Groups) != 1 || resource.Groups[0].Value != group.ID ||
		resource.Groups[0].Ref != "/scim/v2/Groups/"+group.ID ||
		resource.Groups[0].Type != "Group" || resource.Groups[0].Display != "Engineering" {
		t.Fatalf("user groups = %+v", resource.Groups)
	}

	w = request(router, http.MethodPatch, "/scim/v2/Users/"+user.ID, token,
		`{"Operations":[{"op":"add","path":"groups","value":[{"value":"`+group.ID+`"}]}]}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"scimType":"invalidPath"`) {
		t.Fatalf("groups should be read-only: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestSCIMMeUsesBoundTokenSubject(t *testing.T) {
	router, token := newBoundSCIMRouter(t, "u_bound")
	w := request(router, http.MethodGet, "/scim/v2/Me", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("/Me: status=%d body=%s", w.Code, w.Body.String())
	}
	var resource struct {
		ID       string `json:"id"`
		UserName string `json:"userName"`
	}
	decodeJSON(t, w.Body.String(), &resource)
	if resource.ID != "u_bound" || resource.UserName != "bound-user" {
		t.Fatalf("/Me resource = %+v", resource)
	}
}
