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
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

type groupGrantEffectiveStub struct{}

func (groupGrantEffectiveStub) LoadForGroup(context.Context, string, string) ([]iamrbac.RoleBinding, error) {
	return []iamrbac.RoleBinding{{TenantID: "t1", Subject: "u1", Role: "reader"}}, nil
}

func TestGroupGrantRoutesCreateListEffectiveRevoke(t *testing.T) {
	repo := repository.NewMemoryGroupGrantRepository()
	repo.Seed(domain.SCIMGroup{ID: "g1", TenantID: "t1", DisplayName: "Readers"},
		domain.Role{ID: "r1", TenantID: "t1", Code: "reader", ScopeType: domain.ScopeTenant})
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.GroupGrantSvc = service.NewGroupGrantService(repo, groupGrantEffectiveStub{}, testsupport.TenantWideScope{},
		service.NewRoleAuthority(repo, repo, repo, testsupport.TenantWideScope{}))
	router := handler.NewRouter(deps)

	created := doJSON(t, router, http.MethodPost, "/api/v1/group-bindings",
		`{"group_id":"g1","role_id":"r1"}`, "t1")
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d body = %s", created.Code, created.Body.String())
	}
	var createdBody struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &createdBody); err != nil || createdBody.Data.ID == "" {
		t.Fatalf("create body = %s err = %v", created.Body.String(), err)
	}
	bindingID := createdBody.Data.ID

	listed := doJSON(t, router, http.MethodGet, "/api/v1/group-bindings?group_id=g1", "", "t1")
	if listed.Code != http.StatusOK {
		t.Fatalf("list status = %d body = %s", listed.Code, listed.Body.String())
	}
	var listBody struct {
		Data struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &listBody); err != nil || len(listBody.Data.Items) != 1 {
		t.Fatalf("list body = %s err = %v", listed.Body.String(), err)
	}

	effective := doJSON(t, router, http.MethodGet, "/api/v1/group-bindings/effective?group_id=g1", "", "t1")
	if effective.Code != http.StatusOK {
		t.Fatalf("effective status = %d body = %s", effective.Code, effective.Body.String())
	}
	var grantsBody struct {
		Data struct {
			Items []struct {
				UserID string `json:"user_id"`
				Role   string `json:"role"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(effective.Body.Bytes(), &grantsBody); err != nil || len(grantsBody.Data.Items) != 1 ||
		grantsBody.Data.Items[0].UserID != "u1" || grantsBody.Data.Items[0].Role != "reader" {
		t.Fatalf("effective body = %s err = %v", effective.Body.String(), err)
	}

	deleted := doJSON(t, router, http.MethodDelete, "/api/v1/group-bindings/"+bindingID, "", "t1")
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d body = %s", deleted.Code, deleted.Body.String())
	}
	listed = doJSON(t, router, http.MethodGet, "/api/v1/group-bindings?group_id=g1", "", "t1")
	listBody = struct {
		Data struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		} `json:"data"`
	}{}
	if err := json.Unmarshal(listed.Body.Bytes(), &listBody); err != nil || len(listBody.Data.Items) != 0 {
		t.Fatalf("list after revoke = %s err = %v", listed.Body.String(), err)
	}
}
