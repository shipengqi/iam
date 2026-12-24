package scim_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/scim"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
)

type fakeTokenRepo struct {
	token      domain.SCIMToken
	touchCalls int
}

func newUserSvcForTest(repo repository.UserRepository, orgRepo repository.OrgRepository) *service.UserService {
	deps := testsupport.UserServiceDeps(repo, orgRepo, defaultTenantConfigs{}, testsupport.NewMemberStore(repo))
	return service.NewUserService(deps)
}

func (f *fakeTokenRepo) Create(ctx context.Context, token *domain.SCIMToken) error {
	f.token = *token
	return nil
}

func (f *fakeTokenRepo) GetByHash(ctx context.Context, hash string) (*domain.SCIMToken, error) {
	if hash == f.token.TokenHash {
		token := f.token
		return &token, nil
	}
	return nil, repository.ErrNotFound
}

func (f *fakeTokenRepo) List(ctx context.Context) ([]domain.SCIMToken, error) {
	return []domain.SCIMToken{f.token}, nil
}

func (f *fakeTokenRepo) Revoke(ctx context.Context, id string) error { return nil }

func (f *fakeTokenRepo) Touch(ctx context.Context, id string) error {
	f.touchCalls++
	now := time.Now().UTC()
	f.token.LastUsedAt = &now
	return nil
}

func newSCIMRouterWithTokens(t *testing.T) (*scim.Router, string, *fakeTokenRepo) {
	t.Helper()
	userRepo := repository.NewMemoryUserRepository()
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
	return router, plain, tokens
}

func newSCIMRouter(t *testing.T) (*scim.Router, string) {
	router, token, _ := newSCIMRouterWithTokens(t)
	return router, token
}

// ADMIN-27：鉴权命中后不应每个请求都同步写 last_used_at，
// 仅在从未使用或距上次刷新超过阈值时才 Touch。
func TestSCIMTokenTouchThrottled(t *testing.T) {
	router, token, tokens := newSCIMRouterWithTokens(t)

	recent := time.Now().UTC().Add(-5 * time.Second)
	tokens.token.LastUsedAt = &recent
	w := request(router, http.MethodGet, "/scim/v2/ServiceProviderConfig", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if tokens.touchCalls != 0 {
		t.Fatalf("recent LastUsedAt must skip Touch, calls=%d", tokens.touchCalls)
	}

	stale := time.Now().UTC().Add(-10 * time.Minute)
	tokens.token.LastUsedAt = &stale
	w = request(router, http.MethodGet, "/scim/v2/ServiceProviderConfig", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if tokens.touchCalls != 1 {
		t.Fatalf("stale LastUsedAt must trigger Touch once, calls=%d", tokens.touchCalls)
	}
	// 紧接着的请求看到已刷新为当前时间的 LastUsedAt，必须被节流。
	w = request(router, http.MethodGet, "/scim/v2/ServiceProviderConfig", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if tokens.touchCalls != 1 {
		t.Fatalf("second request must be throttled, calls=%d", tokens.touchCalls)
	}

	tokens.token.LastUsedAt = nil
	w = request(router, http.MethodGet, "/scim/v2/ServiceProviderConfig", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if tokens.touchCalls != 2 {
		t.Fatalf("nil LastUsedAt must trigger Touch, calls=%d", tokens.touchCalls)
	}
}

func request(router http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Content-Type", "application/scim+json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// SCIM 写请求同样受 1 MiB 请求体上限约束：超限与普通语法错误都返回
// 400 invalidSyntax，但 detail 区分二者（ADMIN-12）。
func TestSCIMRejectsOversizedRequestBody(t *testing.T) {
	router, token := newSCIMRouter(t)
	oversized := `{"displayName":"` + strings.Repeat("x", httpmiddleware.MaxJSONBodyBytes) + `"}`
	for _, tc := range []struct {
		name     string
		body     string
		wantBody string
	}{
		{"over limit", oversized, "request body too large"},
		{"malformed", `{"displayName":`, "invalid JSON body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(router, http.MethodPost, "/scim/v2/Groups", token, tc.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			if w.Header().Get("Content-Type") != "application/scim+json" {
				t.Fatalf("content-type=%q", w.Header().Get("Content-Type"))
			}
			var body struct {
				Schemas  []string `json:"schemas"`
				ScimType string   `json:"scimType"`
				Detail   string   `json:"detail"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.ScimType != "invalidSyntax" || body.Detail != tc.wantBody {
				t.Fatalf("error = %+v", body)
			}
		})
	}
}

func TestSCIMRequiresBearerToken(t *testing.T) {
	router, _ := newSCIMRouter(t)
	w := request(router, http.MethodGet, "/scim/v2/ServiceProviderConfig", "", "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "urn:ietf:params:scim:api:messages:2.0:Error") {
		t.Fatalf("missing SCIM error schema: %s", w.Body.String())
	}
}

func TestSCIMServiceProviderConfigAndResourceTypes(t *testing.T) {
	router, token := newSCIMRouter(t)
	for _, path := range []string{"/scim/v2/ServiceProviderConfig", "/scim/v2/ResourceTypes", "/scim/v2/Schemas"} {
		w := request(router, http.MethodGet, path, token, "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", path, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "schemas") {
			t.Fatalf("%s: missing schemas", path)
		}
	}
}

func TestSCIMUserLifecycle(t *testing.T) {
	router, token := newSCIMRouter(t)
	body := `{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName":"alice@example.com",
		"password":"Passw0rd!2026",
		"displayName":"Alice",
		"emails":[{"value":"alice@example.com","primary":true}]
	}`
	w := request(router, http.MethodPost, "/scim/v2/Users", token, body)
	if w.Code != http.StatusCreated {
		t.Fatalf("create: status=%d body=%s", w.Code, w.Body.String())
	}
	var created struct {
		ID       string `json:"id"`
		UserName string `json:"userName"`
		Active   bool   `json:"active"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID == "" || created.UserName != "alice@example.com" || !created.Active {
		t.Fatalf("unexpected user %+v", created)
	}

	w = request(router, http.MethodGet, `/scim/v2/Users?filter=userName%20eq%20%22alice@example.com%22`, token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), created.ID) {
		t.Fatalf("filter: status=%d body=%s", w.Code, w.Body.String())
	}

	patch := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`
	w = request(router, http.MethodPatch, "/scim/v2/Users/"+created.ID, token, patch)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"active":false`) {
		t.Fatalf("patch: status=%d body=%s", w.Code, w.Body.String())
	}

	w = request(router, http.MethodDelete, "/scim/v2/Users/"+created.ID, token, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete: status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestSCIMCombinedRouterDispatch(t *testing.T) {
	scimRouter, token := newSCIMRouter(t)
	admin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	combined := handler.NewCombinedRouter(admin, scimRouter)
	w := request(combined, http.MethodGet, "/scim/v2/ServiceProviderConfig", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("scim dispatch: status=%d body=%s", w.Code, w.Body.String())
	}
	w = request(combined, http.MethodGet, "/api/v1/users", "", "")
	if w.Code != http.StatusTeapot {
		t.Fatalf("admin dispatch: status=%d", w.Code)
	}
}

func TestSCIMGroupLifecycle(t *testing.T) {
	router, token := newSCIMRouter(t)
	w := request(router, http.MethodPost, "/scim/v2/Groups", token,
		`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"研发部"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create group: status=%d body=%s", w.Code, w.Body.String())
	}
	var group struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &group); err != nil || group.ID == "" {
		t.Fatalf("decode group: %v %s", err, w.Body.String())
	}
	w = request(router, http.MethodGet, "/scim/v2/Groups/"+group.ID, token, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "研发部") {
		t.Fatalf("get group: status=%d body=%s", w.Code, w.Body.String())
	}
}

type defaultTenantConfigs struct{}

func (defaultTenantConfigs) GetConfig(context.Context, string) (*domain.TenantConfig, error) {
	cfg := domain.DefaultTenantConfig()
	return &cfg, nil
}
