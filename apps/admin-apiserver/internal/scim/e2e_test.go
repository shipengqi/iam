package scim_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm/clause"
)

// 端到端：真实 Postgres + SCIM HTTP 路由，覆盖用户/组供应生命周期。
func TestE2ESCIMWithRealDatabase(t *testing.T) {
	dsn := os.Getenv("E2E_DB_DSN")
	if dsn == "" {
		dsn = os.Getenv("TEST_PG_DSN")
	}
	if dsn == "" {
		t.Skip("E2E_DB_DSN not set")
	}
	gdb, err := db.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	token := "e2e-scim-token-value"
	sum := sha256.Sum256([]byte(token))
	hash := hex.EncodeToString(sum[:])
	// SCIM 认证同时做租户准入（ADMIN-09），夹具必须自己拥有一个活跃租户，
	// 不能依赖同库其它用例遗留的 t_test。
	const tenantID = "t_scim_e2e"
	cleanup := func() {
		_ = gdb.Exec(`DELETE FROM scim_group_members WHERE group_id IN (SELECT id FROM scim_groups WHERE tenant_id = ? OR external_id = ? OR id LIKE 'g_e2e_%')`, tenantID, "e2e-ext-group").Error
		_ = gdb.Exec(`DELETE FROM scim_groups WHERE tenant_id = ? OR external_id = ? OR id LIKE 'g_e2e_%'`, tenantID, "e2e-ext-group").Error
		_ = gdb.Exec(`DELETE FROM scim_user_ext WHERE user_id IN (SELECT id FROM users WHERE email = ? AND tenant_id = ?)`,
			"e2e-scim-user@example.com", tenantID).Error
		_ = gdb.Exec(`DELETE FROM scim_tokens WHERE tenant_id = ?`, tenantID).Error
		_ = gdb.Exec(`DELETE FROM audit_logs WHERE target LIKE '%e2e-scim-user@example.com%'`).Error
		_ = gdb.Exec(`DELETE FROM users WHERE email = ? AND tenant_id = ?`, "e2e-scim-user@example.com", tenantID).Error
		_ = gdb.Exec(`DELETE FROM tenants WHERE id = ?`, tenantID).Error
	}
	cleanup()
	defer cleanup()
	now := time.Now().UTC()
	// 共享 E2E 库里可能残留同名租户；夹具负责把它恢复成活跃状态，
	// 否则本轮认证会因准入判定被拒，掩盖真正的回归。
	if err := gdb.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "id"}},
		DoUpdates: clause.Assignments(map[string]any{"status": domain.AccountActive, "deleted_at": nil}),
	}).Create(&domain.Tenant{
		ID: tenantID, Code: "scim-e2e", Name: "SCIM E2E", Status: domain.AccountActive,
		AuthPolicy: "{}", PasswordPolicy: "{}", LoginPolicy: "{}", PolicyVersion: 1,
		CreatedAt: now, UpdatedAt: now,
	}).Error; err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	if err := gdb.Exec(`INSERT INTO scim_tokens (id,tenant_id,name,prefix,token_hash,created_at) VALUES (?,?,?,?,?,?)`,
		"scimt_e2e", tenantID, "e2e", "e2e", hash, now).Error; err != nil {
		t.Fatal(err)
	}

	store := db.New(gdb)
	userRepo := repository.NewGormUserRepository(store)
	orgRepo := repository.NewGormOrgRepository(store)
	tokenRepo := repository.NewGormSCIMTokenRepository(store)
	userSvc := newUserSvcForTest(userRepo, orgRepo)
	router := scim.NewRouter(
		userSvc.SCIMProvisioner(repository.NewGormSCIMGroupRepository(store), repository.NewGormSCIMUserExtRepository(store)),
		tokenRepo,
	)

	w := request(router, http.MethodGet, "/scim/v2/ServiceProviderConfig", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("config: status=%d body=%s", w.Code, w.Body.String())
	}

	userBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"e2e-scim-user@example.com","externalId":"e2e-ext-user","password":"Passw0rd!2026","displayName":"E2E SCIM","name":{"givenName":"E2E","familyName":"SCIM"},"emails":[{"value":"e2e-scim-user@example.com","primary":true}]}`
	w = request(router, http.MethodPost, "/scim/v2/Users", token, userBody)
	if w.Code != http.StatusCreated {
		t.Fatalf("create user: status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		ID         string `json:"id"`
		ExternalID string `json:"externalId"`
		Meta       struct {
			Version string `json:"version"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil || created.ID == "" {
		t.Fatalf("decode user: %v %s", err, w.Body.String())
	}
	if created.ExternalID != "e2e-ext-user" || created.Meta.Version != `"1"` || w.Header().Get("ETag") != `"1"` {
		t.Fatalf("user meta/externalId: %+v etag=%s", created, w.Header().Get("ETag"))
	}

	w = request(router, http.MethodGet, `/scim/v2/Users?filter=userName%20eq%20%22e2e-scim-user@example.com%22`, token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), created.ID) {
		t.Fatalf("filter: status=%d body=%s", w.Code, w.Body.String())
	}

	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"password","value":"NewPassw0rd!2026"},{"op":"replace","path":"active","value":false}]}`
	w = request(router, http.MethodPatch, "/scim/v2/Users/"+created.ID, token, patch)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"active":false`) {
		t.Fatalf("patch: status=%d body=%s", w.Code, w.Body.String())
	}
	var user domain.User
	if err := gdb.Raw(`SELECT * FROM users WHERE id = ?`, created.ID).First(&user).Error; err != nil {
		t.Fatal(err)
	}
	if user.Status != "suspended" {
		t.Fatalf("user should be suspended, got %s", user.Status)
	}

	groupBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"E2E SCIM Group","externalId":"e2e-ext-group","members":[{"value":"` + created.ID + `","type":"User"}]}`
	w = request(router, http.MethodPost, "/scim/v2/Groups", token, groupBody)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group: status=%d body=%s", w.Code, w.Body.String())
	}
	var group struct {
		ID         string `json:"id"`
		ExternalID string `json:"externalId"`
		Members    []struct {
			Value string `json:"value"`
			Ref   string `json:"$ref"`
			Type  string `json:"type"`
		} `json:"members"`
		Meta struct {
			Version string `json:"version"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &group); err != nil || group.ID == "" {
		t.Fatalf("decode group: %v %s", err, w.Body.String())
	}
	if group.ExternalID != "e2e-ext-group" || len(group.Members) != 1 {
		t.Fatalf("group externalId/members: %+v", group)
	}
	if group.Members[0].Ref != "/scim/v2/Users/"+created.ID || group.Members[0].Type != "User" {
		t.Fatalf("member $ref/type: %+v", group.Members[0])
	}
	w = request(router, http.MethodGet, "/scim/v2/Groups/"+group.ID, token, "")
	if w.Code != http.StatusOK || group.Meta.Version != `"1"` {
		t.Fatalf("get group: status=%d body=%s", w.Code, w.Body.String())
	}

	// RFC 7644 PUT 整体替换与 If-Match 版本校验。
	putBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"e2e-scim-user@example.com","externalId":"e2e-ext-user","displayName":"E2E SCIM Renamed","active":true,"emails":[{"value":"e2e-scim-user@example.com","primary":true}]}`
	req := httptest.NewRequest(http.MethodPut, "/scim/v2/Users/"+created.ID, strings.NewReader(putBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/scim+json")
	// PATCH 内每个 UserService 写（改密、停用）都会推进 users.version，
	// 不能再硬编码具体数字；以实际读到的 ETag 作为 If-Match。
	w = request(router, http.MethodGet, "/scim/v2/Users/"+created.ID, token, "")
	currentETag := w.Header().Get("ETag")
	if currentETag == "" {
		t.Fatal("missing ETag after PATCH")
	}
	req.Header.Set("If-Match", currentETag)
	w = httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "E2E SCIM Renamed") || w.Header().Get("ETag") == currentETag {
		t.Fatalf("PUT user: status=%d body=%s etag=%s (before %s)", w.Code, w.Body.String(), w.Header().Get("ETag"), currentETag)
	}
	w = request(router, http.MethodGet, "/scim/v2/Users?filter="+url.QueryEscape(`externalId eq "e2e-ext-user"`), token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"totalResults":1`) {
		t.Fatalf("filter by externalId: status=%d body=%s", w.Code, w.Body.String())
	}

	w = request(router, http.MethodDelete, "/scim/v2/Users/"+created.ID, token, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete user: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(router, http.MethodDelete, "/scim/v2/Groups/"+group.ID, token, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete group: status=%d body=%s", w.Code, w.Body.String())
	}
}
