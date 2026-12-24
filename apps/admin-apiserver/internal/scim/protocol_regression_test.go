package scim

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
)

type protocolTokenRepo struct{ token domain.SCIMToken }

func (f *protocolTokenRepo) Create(context.Context, *domain.SCIMToken) error { return nil }
func (f *protocolTokenRepo) GetByHash(_ context.Context, h string) (*domain.SCIMToken, error) {
	if h == f.token.TokenHash {
		cp := f.token
		return &cp, nil
	}
	return nil, repository.ErrNotFound
}
func (f *protocolTokenRepo) List(context.Context) ([]domain.SCIMToken, error) {
	return []domain.SCIMToken{f.token}, nil
}
func (f *protocolTokenRepo) Revoke(context.Context, string) error { return nil }
func (f *protocolTokenRepo) Touch(context.Context, string) error  { return nil }

type protocolTenantPolicies struct{}

func (protocolTenantPolicies) GetConfig(context.Context, string) (*domain.TenantConfig, error) {
	cfg := domain.DefaultTenantConfig()
	return &cfg, nil
}

func TestProjectResourcePreservesCamelCaseAttributesAndExcludedAttributes(t *testing.T) {
	res := scimUser{
		Schemas:     []string{userSchema},
		ID:          "u_1",
		UserName:    "alice",
		DisplayName: "Alice Lin",
		Name:        &name{Formatted: "Alice Lin", GivenName: "Alice", FamilyName: "Lin"},
		Emails:      []valueItem{{Value: "alice@example.com", Primary: true}},
		Active:      true,
	}

	// 1) attributes 含驼峰子属性（name.givenName）与多值子属性（emails.value）
	proj, err := projectResource(res, []string{"name.givenName", "emails.value"}, nil)
	if err != nil {
		t.Fatalf("project attributes: %v", err)
	}
	obj := proj.(map[string]any)
	nameObj, ok := obj["name"].(map[string]any)
	if !ok || nameObj["givenName"] != "Alice" || nameObj["familyName"] != nil {
		t.Fatalf("projected name = %#v, want only givenName=Alice", obj["name"])
	}
	emails, ok := obj["emails"].([]any)
	if !ok || len(emails) != 1 || emails[0].(map[string]any)["value"] != "alice@example.com" {
		t.Fatalf("projected emails = %#v", obj["emails"])
	}

	// 2) excludedAttributes 含驼峰顶级键（displayName、userName）与子属性（name.familyName）
	excl, err := projectResource(res, nil, []string{"displayName", "userName", "name.familyName"})
	if err != nil {
		t.Fatalf("project excluded: %v", err)
	}
	eobj := excl.(map[string]any)
	if _, exists := eobj["displayName"]; exists {
		t.Fatalf("displayName should be excluded: %#v", eobj)
	}
	if _, exists := eobj["userName"]; exists {
		t.Fatalf("userName should be excluded: %#v", eobj)
	}
	if ename := eobj["name"].(map[string]any); ename["familyName"] != nil || ename["givenName"] != "Alice" {
		t.Fatalf("excluded name.familyName failed: %#v", ename)
	}
}

func TestSCIMCreateInactiveAndUsernameOnlyAndPatchRemoveAndGroupClear(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_scim")
	userRepo := repository.NewMemoryUserRepository()
	orgRepo := repository.NewMemoryOrgRepository()
	userSvc := service.NewUserService(testsupport.UserServiceDeps(
		userRepo, orgRepo, protocolTenantPolicies{}, testsupport.NewMemberStore(userRepo),
	))
	groupRepo := repository.NewMemorySCIMGroupRepository()
	plain := "scim-proto-token"
	sum := sha256.Sum256([]byte(plain))
	tokens := &protocolTokenRepo{token: domain.SCIMToken{
		ID: "st_1", TenantID: "t_scim", TokenHash: hex.EncodeToString(sum[:]),
	}}
	prov := userSvc.SCIMProvisioner(groupRepo, repository.NewMemorySCIMUserExtRepository())
	router := NewRouter(prov, tokens)

	doReq := func(method, path, body, ifMatch string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+plain)
		req.Header.Set("Content-Type", "application/scim+json")
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}

	// 1) POST /Users 仅传 userName + active: false + name.givenName/familyName
	w := doReq(http.MethodPost, "/scim/v2/Users",
		`{"userName":"inactive-only","active":false,"name":{"givenName":"Ada","familyName":"Lovelace"}}`, "")
	if w.Code != http.StatusCreated {
		t.Fatalf("create userName-only inactive user: status=%d body=%s", w.Code, w.Body.String())
	}
	var created scimUser
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Active {
		t.Fatalf("expected active=false, got active=true")
	}
	if created.DisplayName != "Ada Lovelace" {
		t.Fatalf("displayName = %q, want Ada Lovelace", created.DisplayName)
	}

	// 2) PATCH /Users/:id remove displayName（Value=nil）应成功清空而非报 400
	wPatch := doReq(http.MethodPatch, "/scim/v2/Users/"+created.ID,
		`{"Operations":[{"op":"remove","path":"displayName"}]}`, `"1"`)
	if wPatch.Code != http.StatusOK {
		t.Fatalf("patch remove displayName: status=%d body=%s", wPatch.Code, wPatch.Body.String())
	}

	// 3) ReplaceUser 事务内校验 ExpectedVersion：版本不符返回 ErrVersionConflict → 412
	if _, err := prov.ReplaceUser(ctx, created.ID, service.UserReplaceInput{Force: true, ExpectedVersion: 1}); err != repository.ErrVersionConflict {
		t.Fatalf("stale ExpectedVersion err = %v, want ErrVersionConflict", err)
	}

	// 4) Group PATCH 无 path 对象与 remove members（无 value 清空全员）及嵌套环 400
	wG1 := doReq(http.MethodPost, "/scim/v2/Groups",
		`{"displayName":"Eng","members":[{"value":"`+created.ID+`","type":"User"}]}`, "")
	if wG1.Code != http.StatusCreated {
		t.Fatalf("create group1: %d %s", wG1.Code, wG1.Body.String())
	}
	var g1 scimGroup
	_ = json.Unmarshal(wG1.Body.Bytes(), &g1)

	wG2 := doReq(http.MethodPost, "/scim/v2/Groups",
		`{"displayName":"Platform","members":[{"value":"`+g1.ID+`","type":"Group"}]}`, "")
	if wG2.Code != http.StatusCreated {
		t.Fatalf("create group2: %d %s", wG2.Code, wG2.Body.String())
	}
	var g2 scimGroup
	_ = json.Unmarshal(wG2.Body.Bytes(), &g2)
	// 内存 SCIM 仓储不再使用 DryRun Postgres 句柄，嵌套组成员必须返回真实展示名。
	if len(g2.Members) != 1 || g2.Members[0].Display != "Eng" {
		t.Fatalf("nested group member display = %+v, want Display=Eng", g2.Members)
	}

	// 嵌套环：给 g1 加入 g2（g2 -> g1 -> g2）必须返回 400 invalidValue，而非 500
	wCycle := doReq(http.MethodPatch, "/scim/v2/Groups/"+g1.ID,
		`{"Operations":[{"op":"add","path":"members","value":[{"value":"`+g2.ID+`","type":"Group"}]}]}`, "")
	if wCycle.Code != http.StatusBadRequest {
		t.Fatalf("group cycle status = %d, want 400; body=%s", wCycle.Code, wCycle.Body.String())
	}

	// 无 path 对象 PATCH + remove members（无 value 清空全员）
	wGPatch := doReq(http.MethodPatch, "/scim/v2/Groups/"+g1.ID,
		`{"Operations":[{"op":"replace","value":{"displayName":"Engineering"}},{"op":"remove","path":"members"}]}`, "")
	if wGPatch.Code != http.StatusOK {
		t.Fatalf("group path-less + remove members: status=%d body=%s", wGPatch.Code, wGPatch.Body.String())
	}
	var g1Updated scimGroup
	_ = json.Unmarshal(wGPatch.Body.Bytes(), &g1Updated)
	if g1Updated.DisplayName != "Engineering" || len(g1Updated.Members) != 0 {
		t.Fatalf("updated group = %+v", g1Updated)
	}

	// 8. 发现端点返回 ListResponse、支持单项路由，且单资源 GET 支持 attributes/excludedAttributes。
	wRT := doReq(http.MethodGet, "/scim/v2/ResourceTypes", "", "")
	if wRT.Code != http.StatusOK {
		t.Fatalf("ResourceTypes: %d %s", wRT.Code, wRT.Body.String())
	}
	var rtList struct {
		Schemas []string `json:"schemas"`
	}
	_ = json.Unmarshal(wRT.Body.Bytes(), &rtList)
	if len(rtList.Schemas) != 1 || rtList.Schemas[0] != "urn:ietf:params:scim:api:messages:2.0:ListResponse" {
		t.Fatalf("ResourceTypes schemas = %v, want ListResponse", rtList.Schemas)
	}
	if wRT1 := doReq(http.MethodGet, "/scim/v2/ResourceTypes/User", "", ""); wRT1.Code != http.StatusOK {
		t.Fatalf("ResourceTypes/User: %d %s", wRT1.Code, wRT1.Body.String())
	}
	if wS1 := doReq(http.MethodGet, "/scim/v2/Schemas/"+userSchema, "", ""); wS1.Code != http.StatusOK {
		t.Fatalf("Schemas/User: %d %s", wS1.Code, wS1.Body.String())
	}
	wSingle := doReq(http.MethodGet, "/scim/v2/Users/"+created.ID+"?attributes=userName", "", "")
	if wSingle.Code != http.StatusOK {
		t.Fatalf("single user projection: %d %s", wSingle.Code, wSingle.Body.String())
	}
	var singleMap map[string]any
	_ = json.Unmarshal(wSingle.Body.Bytes(), &singleMap)
	if singleMap["userName"] == nil || singleMap["displayName"] != nil {
		t.Fatalf("single user attributes projection failed: %+v", singleMap)
	}
}
