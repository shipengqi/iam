package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

// ADMIN-05 item 4: POST /api/v1/scim-tokens is authorized as (scim-token,
// create) in the X-Org-ID-selected organization, but the token it mints is a
// tenant-wide provisioning credential: /scim/v2/Users/* has no RBAC check and
// bypasses the account gate. An organization-scoped caller must therefore be
// refused, and only a tenant-wide caller may receive the plaintext token.
func TestSCIMTokenMintRequiresTenantWideAuthority(t *testing.T) {
	userRepo := repository.NewMemoryUserRepository()
	if err := userRepo.Create(context.Background(), &domain.User{
		ID: "u_scim", TenantID: "t_scope", Username: "scim-subject", Status: domain.AccountActive,
	}); err != nil {
		t.Fatal(err)
	}
	tokens := &fakeSCIMTokenRepo{tokens: map[string]*domain.SCIMToken{}}
	userSvc := newUserSvcForTest(userRepo, repository.NewMemoryOrgRepository())

	build := func(scopes service.ScopeResolver) http.Handler {
		deps := fullRouterDeps(nil, nil, userSvc, nil, userRepo)
		deps.SCIMTokenSvc = service.NewSCIMTokenService(tokens, userSvc, scopes)
		return handler.NewRouter(deps)
	}

	scoped := build(orgOnlyScope{orgs: map[string]bool{"org_a": true}})
	w := doJSONWithOrg(t, scoped, http.MethodPost, "/api/v1/scim-tokens",
		`{"name":"ci","user_id":"u_scim"}`, "t_scope", "org_a")
	if w.Code != http.StatusForbidden {
		t.Fatalf("org-scoped mint status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
	if len(tokens.tokens) != 0 {
		t.Fatalf("rejected mint persisted a token: %+v", tokens.tokens)
	}

	wide := build(testsupport.TenantWideScope{})
	w = doJSONWithOrg(t, wide, http.MethodPost, "/api/v1/scim-tokens",
		`{"name":"ci","user_id":"u_scim"}`, "t_scope", "")
	if w.Code != http.StatusCreated {
		t.Fatalf("tenant-wide mint status = %d, want 201; body = %s", w.Code, w.Body.String())
	}
	var body struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Data.Token == "" {
		t.Fatalf("tenant-wide mint returned no plaintext token: %s (%v)", w.Body.String(), err)
	}
}

// ADMIN-05 item 1 at the transport level: the group-binding endpoint is the
// escalation primitive, so an organization-scoped administrator is refused
// before the service ever loads the group or role.
func TestGroupBindingCreateRequiresTenantWideAuthority(t *testing.T) {
	repo := repository.NewMemoryGroupGrantRepository()
	repo.Seed(domain.SCIMGroup{ID: "g1", TenantID: "t_scope", DisplayName: "Readers"},
		domain.Role{ID: "r1", TenantID: "t_scope", Code: "reader", ScopeType: domain.ScopeTenant})

	build := func(scopes service.ScopeResolver) http.Handler {
		deps := fullRouterDeps(nil, nil, nil, nil, nil)
		deps.GroupGrantSvc = service.NewGroupGrantService(repo, groupGrantEffectiveStub{}, scopes,
			service.NewRoleAuthority(repo, repo, repo, scopes))
		return handler.NewRouter(deps)
	}

	scoped := build(orgOnlyScope{orgs: map[string]bool{"org_a": true}})
	w := doJSONWithOrg(t, scoped, http.MethodPost, "/api/v1/group-bindings",
		`{"group_id":"g1","role_id":"r1"}`, "t_scope", "org_a")
	if w.Code != http.StatusForbidden {
		t.Fatalf("org-scoped create status = %d, want 403; body = %s", w.Code, w.Body.String())
	}

	wide := build(testsupport.TenantWideScope{})
	w = doJSONWithOrg(t, wide, http.MethodPost, "/api/v1/group-bindings",
		`{"group_id":"g1","role_id":"r1"}`, "t_scope", "")
	if w.Code != http.StatusCreated {
		t.Fatalf("tenant-wide create status = %d, want 201; body = %s", w.Code, w.Body.String())
	}
}
