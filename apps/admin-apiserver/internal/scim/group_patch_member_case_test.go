package scim_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/packages/go/domain"
)

func newSCIMRouterWithUsers(t *testing.T, users ...*domain.User) (*scim.Router, string) {
	t.Helper()
	userRepo := repository.NewMemoryUserRepository()
	for _, u := range users {
		if err := userRepo.Create(context.Background(), u); err != nil {
			t.Fatalf("seed user %s: %v", u.ID, err)
		}
	}
	orgRepo := repository.NewMemoryOrgRepository()
	plain := "scim-test-token"
	sum := sha256.Sum256([]byte(plain))
	tokens := &fakeTokenRepo{token: domain.SCIMToken{
		ID: "t1", TenantID: "t_test", Name: "test",
		TokenHash: hex.EncodeToString(sum[:]), CreatedAt: time.Now().UTC(),
	}}
	userSvc := newUserSvcForTest(userRepo, orgRepo)
	router := scim.NewRouter(
		userSvc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository()),
		tokens,
	)
	return router, plain
}

// ADMIN-15: PATCH /scim/v2/Groups/:id 的成员过滤路径必须保留成员 ID 的原始大小写。
// 之前整条 path 先被 ToLower，`members[value eq "u_AliceCase"]` 提取成
// `u_alicecase`，含大写字母的成员既删不掉也替换不了。
func TestSCIMGroupPatchMemberFilterPreservesCase(t *testing.T) {
	const (
		aliceID = "u_AliceCase"
		bobID   = "u_BobCase"
	)
	router, token := newSCIMRouterWithUsers(t,
		&domain.User{ID: aliceID, TenantID: "t_test", Username: "alice", Status: domain.AccountActive},
		&domain.User{ID: bobID, TenantID: "t_test", Username: "bob", Status: domain.AccountActive},
	)
	createGroup := func(name, members string) string {
		t.Helper()
		body := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"` + name + `","members":[` + members + `]}`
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
	member := func(id string) string { return `{"value":"` + id + `","type":"User"}` }

	t.Run("remove by bracket filter", func(t *testing.T) {
		groupID := createGroup("研发", member(aliceID)+","+member(bobID))
		w := request(router, http.MethodPatch, "/scim/v2/Groups/"+groupID, token,
			`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"remove","path":"members[value eq \"`+aliceID+`\"]"}]}`)
		if w.Code != http.StatusOK {
			t.Fatalf("patch remove: status=%d body=%s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), aliceID) {
			t.Fatalf("uppercase member was not removed: %s", w.Body.String())
		}
		if !strings.Contains(w.Body.String(), bobID) {
			t.Fatalf("unrelated member was removed: %s", w.Body.String())
		}
	})

	t.Run("replace by bracket filter keeps original case", func(t *testing.T) {
		groupID := createGroup("运营", member(aliceID))
		w := request(router, http.MethodPatch, "/scim/v2/Groups/"+groupID, token,
			`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"members[VALUE EQ \"`+aliceID+`\"]","value":{"value":"`+bobID+`","type":"User"}}]}`)
		if w.Code != http.StatusOK {
			t.Fatalf("patch replace: status=%d body=%s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), aliceID) || !strings.Contains(w.Body.String(), bobID) {
			t.Fatalf("member replacement failed: %s", w.Body.String())
		}
	})
}
