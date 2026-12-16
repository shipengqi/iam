package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// --- 测试用内存租户仓储 ---

type memTenantRepo struct {
	mu     sync.RWMutex
	byID   map[string]*domain.Tenant
	byCode map[string]*domain.Tenant
	order  []string
}

func newMemTenantRepo() *memTenantRepo {
	return &memTenantRepo{byID: map[string]*domain.Tenant{}, byCode: map[string]*domain.Tenant{}}
}

func (r *memTenantRepo) Create(ctx context.Context, t *domain.Tenant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := *t
	r.byID[t.ID] = &c
	r.byCode[t.Code] = &c
	r.order = append(r.order, t.ID)
	return nil
}
func (r *memTenantRepo) GetByID(ctx context.Context, id string) (*domain.Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.byID[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	c := *t
	return &c, nil
}
func (r *memTenantRepo) GetByCode(ctx context.Context, code string) (*domain.Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.byCode[code]
	if !ok {
		return nil, repository.ErrNotFound
	}
	c := *t
	return &c, nil
}
func (r *memTenantRepo) List(ctx context.Context, offset, limit int) ([]domain.Tenant, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]domain.Tenant, 0, len(r.order))
	for i := len(r.order) - 1; i >= 0; i-- {
		out = append(out, *r.byID[r.order[i]])
	}
	if offset >= len(out) {
		return []domain.Tenant{}, nil
	}
	end := offset + limit
	if end > len(out) {
		end = len(out)
	}
	return out[offset:end], nil
}
func (r *memTenantRepo) Update(ctx context.Context, t *domain.Tenant) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, ok := r.byID[t.ID]
	if !ok {
		return repository.ErrNotFound
	}
	t.PolicyVersion = old.PolicyVersion
	if old.Status != t.Status || old.Region != t.Region || old.AuthPolicy != t.AuthPolicy || old.PasswordPolicy != t.PasswordPolicy || old.LoginPolicy != t.LoginPolicy {
		t.PolicyVersion++
	}
	c := *t
	r.byID[t.ID] = &c
	r.byCode[t.Code] = &c
	return nil
}
func (r *memTenantRepo) Delete(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.byID[id]; ok {
		delete(r.byCode, t.Code)
	}
	delete(r.byID, id)
	return nil
}
func (r *memTenantRepo) ExistsByCode(ctx context.Context, code string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.byCode[code]
	return ok, nil
}
func (r *memTenantRepo) ExistsByDomain(_ context.Context, tenantDomain string, excludeID string) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for id, t := range r.byID {
		if id != excludeID && t.Domain == tenantDomain {
			return true, nil
		}
	}
	return false, nil
}

type fakeLockoutClearer struct{}

func (fakeLockoutClearer) Clear(context.Context, string, string) error { return nil }

func newUserSvcForTest(repo repository.UserRepository, orgRepo repository.OrgRepository, opts ...func(*service.UserServiceDeps)) *service.UserService {
	members := testsupport.NewMemberStore(repo)
	deps := testsupport.UserServiceDeps(repo, orgRepo, defaultTenantConfigs{}, members)
	deps.LockoutClearer = fakeLockoutClearer{}
	deps.LockoutReader = emptyLockouts{}
	for _, opt := range opts {
		opt(&deps)
	}
	return service.NewUserService(deps)
}

// fullRouterDeps builds the same complete graph as production. Tests that
// assert a specific module override the corresponding field before calling
// handler.NewRouter.
func fullRouterDeps(tenantSvc *service.TenantService, orgSvc *service.OrgService,
	userSvc *service.UserService, orgRepo repository.OrgRepository, userRepo repository.UserRepository) handler.RouterDeps {
	if orgRepo == nil {
		orgRepo = repository.NewMemoryOrgRepository()
	}
	if userRepo == nil {
		userRepo = repository.NewMemoryUserRepository()
	}
	if tenantSvc == nil {
		tenantSvc = service.NewTenantService(newMemTenantRepo())
	}
	if orgSvc == nil {
		orgSvc = service.NewOrgService(orgRepo, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{})
	}
	if userSvc == nil {
		userSvc = newUserSvcForTest(userRepo, orgRepo)
	}
	return testsupport.RouterDeps(tenantSvc, orgSvc, userSvc, testsupport.NewMemberStore(userRepo))
}

func newTestRouter() *handler.Router {
	orgRepo := repository.NewMemoryOrgRepository() // orgSvc 与 userSvc 必须共享，否则用户看不到组织
	return handler.NewRouter(fullRouterDeps(nil, nil, nil, orgRepo, repository.NewMemoryUserRepository()))
}

func doJSON(t *testing.T, h http.Handler, method, path, body string, tenantID string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body == "" {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader([]byte(body))
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if tenantID != "" {
		req.Header.Set("X-Tenant-ID", tenantID)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// TestResetUserPasswordEndpoint 管理端重置不验旧密码，但新密码必须真正落库；
// 同时守住它与自助改密（/password，必须验旧密码）的语义分离。
func TestResetUserPasswordEndpoint(t *testing.T) {
	orgRepo := repository.NewMemoryOrgRepository()
	userRepo := repository.NewMemoryUserRepository()
	oldHash, err := passwordhash.Default().Hash("OldPassw0rd!")
	if err != nil {
		t.Fatal(err)
	}
	user := &domain.User{
		ID: "u-reset", TenantID: "t_reset", Username: "alice",
		PasswordHash: oldHash, Status: "active",
	}
	if err := userRepo.Create(context.Background(), user); err != nil {
		t.Fatal(err)
	}
	r := handler.NewRouter(fullRouterDeps(nil, nil, newUserSvcForTest(userRepo, orgRepo), orgRepo, userRepo))

	// 自助改密路径缺 old_password 必须 400，不能被管理端重置路径顶替。
	w := doJSON(t, r, "POST", "/api/v1/users/u-reset/password", `{"new_password":"NewPassw0rd!"}`, "t_reset")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("self-service change without old password: status = %d, body = %s", w.Code, w.Body.String())
	}

	// 管理端重置：只给新密码即可成功。
	w = doJSON(t, r, "POST", "/api/v1/users/u-reset/reset-password", `{"new_password":"NewPassw0rd!"}`, "t_reset")
	if w.Code != http.StatusOK {
		t.Fatalf("admin reset: status = %d, body = %s", w.Code, w.Body.String())
	}
	stored, err := userRepo.GetByID(context.Background(), "u-reset")
	if err != nil {
		t.Fatal(err)
	}
	if !passwordhash.Default().Verify(stored.PasswordHash, "NewPassw0rd!") {
		t.Fatal("new password was not persisted")
	}
	if passwordhash.Default().Verify(stored.PasswordHash, "OldPassw0rd!") {
		t.Fatal("old password must stop working after admin reset")
	}
}

func TestCreateTenantEndpoint(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/tenants", `{"code":"acme","name":"Acme"}`, "")

	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if !env.Success {
		t.Fatalf("success = false: %s", w.Body.String())
	}
}

func TestCreateTenantValidationError(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/tenants", `{"code":"x!","name":"X"}`, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeValidation {
		t.Fatalf("code = %q", env.Error.Code)
	}
}

func TestTenantCRUDEndpoints(t *testing.T) {
	r := newTestRouter()
	// create
	w := doJSON(t, r, "POST", "/api/v1/tenants", `{"code":"acme","name":"Acme"}`, "")
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	data := created.Data.(map[string]any)
	id := data["id"].(string)

	// get
	w = doJSON(t, r, "GET", "/api/v1/tenants/"+id, "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("get status = %d", w.Code)
	}

	// update
	w = doJSON(t, r, "PATCH", "/api/v1/tenants/"+id, `{"name":"Renamed"}`, "")
	if w.Code != http.StatusOK {
		t.Fatalf("patch status = %d, body = %s", w.Code, w.Body.String())
	}

	// list
	w = doJSON(t, r, "GET", "/api/v1/tenants", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("list status = %d", w.Code)
	}

	// delete
	w = doJSON(t, r, "DELETE", "/api/v1/tenants/"+id, "", "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", w.Code)
	}

	// get after delete → 404
	w = doJSON(t, r, "GET", "/api/v1/tenants/"+id, "", "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("get after delete status = %d", w.Code)
	}
}

func TestOrgEndpointsRequireTenantHeader(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/orgs", `{"name":"总部","code":"hq"}`, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeTenantMissing {
		t.Fatalf("code = %q", env.Error.Code)
	}
}

func TestOrgCRUDEndpoints(t *testing.T) {
	r := newTestRouter()
	// create root
	w := doJSON(t, r, "POST", "/api/v1/orgs", `{"name":"总部","code":"hq"}`, "t_1")
	if w.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", w.Code, w.Body.String())
	}
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	rootID := created.Data.(map[string]any)["id"].(string)

	// create child
	w = doJSON(t, r, "POST", "/api/v1/orgs", `{"name":"研发","code":"rd","parent_id":"`+rootID+`"}`, "t_1")
	if w.Code != http.StatusCreated {
		t.Fatalf("child create status = %d, body = %s", w.Code, w.Body.String())
	}
	var childEnv response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &childEnv)
	childID := childEnv.Data.(map[string]any)["id"].(string)

	// descendants
	w = doJSON(t, r, "GET", "/api/v1/orgs/"+rootID+"/descendants", "", "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("descendants status = %d", w.Code)
	}
	var listEnv response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &listEnv)
	items := listEnv.Data.([]any)
	if len(items) != 2 {
		t.Fatalf("descendants = %d, want 2", len(items))
	}

	// move to root
	w = doJSON(t, r, "PATCH", "/api/v1/orgs/"+childID+"/move", `{}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("move status = %d, body = %s", w.Code, w.Body.String())
	}

	// delete parent (should now succeed since child moved out)
	w = doJSON(t, r, "DELETE", "/api/v1/orgs/"+rootID, "", "t_1")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestOrgCreateRejectsUnknownFields(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/orgs", `{"name":"X","code":"x","bogus":1}`, "t_1")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for unknown field", w.Code)
	}
}

func TestUserCRUDEndpoints(t *testing.T) {
	r := newTestRouter()
	// create
	w := doJSON(t, r, "POST", "/api/v1/users", `{"phone":"13800000001","email":"a@x.com","password":"Str0ng!Pass","display_name":"张三"}`, "t_1")
	if w.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", w.Code, w.Body.String())
	}
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	userID := created.Data.(map[string]any)["id"].(string)

	// get
	w = doJSON(t, r, "GET", "/api/v1/users/"+userID, "", "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("get status = %d", w.Code)
	}

	// list
	w = doJSON(t, r, "GET", "/api/v1/users", "", "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("list status = %d", w.Code)
	}

	// update
	w = doJSON(t, r, "PATCH", "/api/v1/users/"+userID, `{"display_name":"李四"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("patch status = %d, body = %s", w.Code, w.Body.String())
	}

	// set status
	w = doJSON(t, r, "PATCH", "/api/v1/users/"+userID+"/status", `{"status":"suspended"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("status status = %d", w.Code)
	}

	// unlock
	w = doJSON(t, r, "POST", "/api/v1/users/"+userID+"/unlock", "", "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("unlock status = %d", w.Code)
	}

	// delete
	w = doJSON(t, r, "DELETE", "/api/v1/users/"+userID, "", "t_1")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d", w.Code)
	}
	w = doJSON(t, r, "GET", "/api/v1/users/"+userID, "", "t_1")
	if w.Code != http.StatusNotFound {
		t.Fatalf("get after delete = %d", w.Code)
	}
}

func TestUserEndpointRequiresTenant(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/users", `{"phone":"13800000001","password":"Str0ng!Pass"}`, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	var env response.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	if env.Error.Code != response.CodeTenantMissing {
		t.Fatalf("code = %q", env.Error.Code)
	}
}

func TestUserChangePasswordEndpoint(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/users", `{"phone":"13800000001","password":"Str0ng!Pass"}`, "t_1")
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	userID := created.Data.(map[string]any)["id"].(string)

	// wrong old password
	w = doJSON(t, r, "POST", "/api/v1/users/"+userID+"/password", `{"old_password":"wrong","new_password":"NewStr0ng!Pass"}`, "t_1")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("wrong old password status = %d", w.Code)
	}

	// correct
	w = doJSON(t, r, "POST", "/api/v1/users/"+userID+"/password", `{"old_password":"Str0ng!Pass","new_password":"NewStr0ng!Pass"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("change password status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestUserBindPhoneAndEmailEndpoints(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/users", `{"phone":"13800000001","email":"old@x.com","password":"Str0ng!Pass"}`, "t_1")
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	userID := created.Data.(map[string]any)["id"].(string)

	w = doJSON(t, r, "PATCH", "/api/v1/users/"+userID+"/phone", `{"phone":"13900000009"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("bind phone status = %d, body = %s", w.Code, w.Body.String())
	}
	w = doJSON(t, r, "PATCH", "/api/v1/users/"+userID+"/email", `{"email":"new@x.com"}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("bind email status = %d", w.Code)
	}
	// invalid phone
	w = doJSON(t, r, "PATCH", "/api/v1/users/"+userID+"/phone", `{"phone":"abc"}`, "t_1")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid phone status = %d", w.Code)
	}
}

func TestUserOrgsEndpoint(t *testing.T) {
	r := newTestRouter()
	// create org
	w := doJSON(t, r, "POST", "/api/v1/orgs", `{"name":"研发","code":"rd"}`, "t_1")
	var orgEnv response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &orgEnv)
	orgID := orgEnv.Data.(map[string]any)["id"].(string)

	// create user with org
	w = doJSON(t, r, "POST", "/api/v1/users", `{"phone":"13800000001","password":"Str0ng!Pass","org_ids":["`+orgID+`"]}`, "t_1")
	if w.Code != http.StatusCreated {
		t.Fatalf("create user status = %d, body = %s", w.Code, w.Body.String())
	}
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	userID := created.Data.(map[string]any)["id"].(string)

	// get orgs
	w = doJSON(t, r, "GET", "/api/v1/users/"+userID+"/orgs", "", "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("get orgs status = %d", w.Code)
	}

	// list org users
	w = doJSON(t, r, "GET", "/api/v1/orgs/"+orgID+"/users", "", "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("list org users status = %d, body = %s", w.Code, w.Body.String())
	}
	var listEnv response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &listEnv)
	page := listEnv.Data.(map[string]any)
	items := page["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("org users = %d, want 1", len(items))
	}

	// set orgs (clear)
	w = doJSON(t, r, "PUT", "/api/v1/users/"+userID+"/orgs", `{"org_ids":[]}`, "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("set orgs status = %d", w.Code)
	}
}

func TestTenantConfigEndpoints(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/tenants", `{"code":"acme","name":"Acme"}`, "")
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	id := created.Data.(map[string]any)["id"].(string)

	// 读取默认配置
	w = doJSON(t, r, "GET", "/api/v1/tenants/"+id+"/config", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("get config status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	cfg := env.Data.(map[string]any)
	auth := cfg["auth"].(map[string]any)
	if auth["sso_enabled"] != true {
		t.Fatalf("SSO should be enabled by default: %v", auth)
	}

	// 更新：关闭 SSO，放宽密码强度
	update := `{"auth":{"sso_enabled":false,"sso_session_ttl":43200,"allow_register":true,"require_mfa":false,"require_verified_email":true,"password_grant":false,"captcha_image_enabled":false,"captcha_behavior_enabled":true},"password":{"min_length":6,"max_length":128,"require_upper":false,"require_lower":true,"require_digit":true,"require_symbol":false,"check_leaked":true,"reset_token_ttl_minutes":15},"login":{"behavior_captcha_after":0,"max_failures":5,"lock_minutes":15,"backoff_factor":2,"mfa_challenge_ttl_seconds":300,"mfa_challenge_max_attempts":5,"session_policy":"multi","max_sessions":10,"idle_timeout_minutes":0,"absolute_timeout_minutes":0}}`
	w = doJSON(t, r, "PUT", "/api/v1/tenants/"+id+"/config", update, "")
	if w.Code != http.StatusOK {
		t.Fatalf("update config status = %d, body = %s", w.Code, w.Body.String())
	}

	// 重新读取确认
	w = doJSON(t, r, "GET", "/api/v1/tenants/"+id+"/config", "", "")
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	cfg = env.Data.(map[string]any)
	auth = cfg["auth"].(map[string]any)
	pw := cfg["password"].(map[string]any)
	if auth["sso_enabled"] != false {
		t.Fatalf("SSO should be disabled: %v", auth)
	}
	if pw["min_length"] != float64(6) || pw["require_symbol"] != false {
		t.Fatalf("password policy not updated: %v", pw)
	}
}

func TestOwnTenantConfigEndpointsUseRequestTenant(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/tenants", `{"code":"acme","name":"Acme"}`, "")
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	id := created.Data.(map[string]any)["id"].(string)

	w = doJSON(t, r, "GET", "/api/v1/tenants/me/config", "", id)
	if w.Code != http.StatusOK {
		t.Fatalf("get own config status = %d, body = %s", w.Code, w.Body.String())
	}

	update := `{"auth":{"sso_enabled":true,"sso_session_ttl":43200,"allow_register":true,"require_mfa":false,"require_verified_email":true,"password_grant":false,"captcha_image_enabled":false,"captcha_behavior_enabled":true},"password":{"min_length":12,"max_length":128,"require_upper":true,"require_lower":true,"require_digit":true,"require_symbol":true,"check_leaked":true,"reset_token_ttl_minutes":15},"login":{"behavior_captcha_after":3,"max_failures":5,"lock_minutes":15,"backoff_factor":2,"mfa_challenge_ttl_seconds":300,"mfa_challenge_max_attempts":5,"session_policy":"multi","max_sessions":10,"idle_timeout_minutes":0,"absolute_timeout_minutes":0}}`
	w = doJSON(t, r, "PUT", "/api/v1/tenants/me/config", update, id)
	if w.Code != http.StatusOK {
		t.Fatalf("update own config status = %d, body = %s", w.Code, w.Body.String())
	}

	// 平台级端点仍从路径取租户 ID，证明两条路由没有混用身份来源。
	w = doJSON(t, r, "GET", "/api/v1/tenants/"+id+"/config", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("platform config status = %d", w.Code)
	}
	var env response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &env)
	pw := env.Data.(map[string]any)["password"].(map[string]any)
	if pw["min_length"] != float64(12) {
		t.Fatalf("own config update did not reach tenant: %v", pw)
	}
}

func TestTenantConfigRejectsInvalid(t *testing.T) {
	r := newTestRouter()
	w := doJSON(t, r, "POST", "/api/v1/tenants", `{"code":"acme","name":"Acme"}`, "")
	var created response.Envelope
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	id := created.Data.(map[string]any)["id"].(string)

	bad := `{"auth":{"sso_enabled":false,"sso_session_ttl":60,"allow_register":true,"require_mfa":false,"require_verified_email":true,"password_grant":false,"captcha_image_enabled":false,"captcha_behavior_enabled":true},"password":{"min_length":8,"max_length":128,"require_upper":true,"require_lower":true,"require_digit":true,"require_symbol":true,"check_leaked":true,"reset_token_ttl_minutes":15},"login":{"behavior_captcha_after":3,"max_failures":5,"lock_minutes":15,"backoff_factor":2,"mfa_challenge_ttl_seconds":300,"mfa_challenge_max_attempts":5,"session_policy":"multi","max_sessions":10,"idle_timeout_minutes":0,"absolute_timeout_minutes":0}}`
	w = doJSON(t, r, "PUT", "/api/v1/tenants/"+id+"/config", bad, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid config status = %d, body = %s", w.Code, w.Body.String())
	}
}

type defaultTenantConfigs struct{}

func (defaultTenantConfigs) GetConfig(context.Context, string) (*domain.TenantConfig, error) {
	cfg := domain.DefaultTenantConfig()
	return &cfg, nil
}

type emptyLockouts struct{}

func (emptyLockouts) Read(_ context.Context, _ string, ids []string) (map[string]*time.Time, error) {
	out := map[string]*time.Time{}
	for _, id := range ids {
		out[id] = nil
	}
	return out, nil
}
