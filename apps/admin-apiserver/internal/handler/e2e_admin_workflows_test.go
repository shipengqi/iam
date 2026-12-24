package handler_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/appselfservice"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/domainverify"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type e2eSelfAuth struct {
	mu      sync.Mutex
	tokens  map[string]*authpb.ValidateTokenResponse
	allowed map[string]bool
}

func (a *e2eSelfAuth) ValidateToken(_ context.Context, in *authpb.ValidateTokenRequest, _ ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if resp, ok := a.tokens[in.GetToken()]; ok {
		return resp, nil
	}
	return &authpb.ValidateTokenResponse{Valid: false}, nil
}

func (a *e2eSelfAuth) Authorize(_ context.Context, in *authpb.AuthorizeRequest, _ ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return &authpb.AuthorizeResponse{Allowed: a.allowed[in.GetToken()]}, nil
}

type e2eMemAppRepo struct {
	mu   sync.Mutex
	apps map[string]*domain.App
}

func (r *e2eMemAppRepo) Create(_ context.Context, app *domain.App) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	clone := *app
	r.apps[app.ID] = &clone
	return nil
}
func (r *e2eMemAppRepo) GetByID(_ context.Context, id string) (*domain.App, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	app, ok := r.apps[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	clone := *app
	return &clone, nil
}
func (r *e2eMemAppRepo) GetByClientID(_ context.Context, clientID string) (*domain.App, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, app := range r.apps {
		if app.ClientID == clientID {
			clone := *app
			return &clone, nil
		}
	}
	return nil, repository.ErrNotFound
}
func (r *e2eMemAppRepo) GetByServiceAccountID(_ context.Context, svcID string) (*domain.App, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, app := range r.apps {
		if app.ServiceAccountID == svcID {
			clone := *app
			return &clone, nil
		}
	}
	return nil, repository.ErrNotFound
}
func (r *e2eMemAppRepo) List(_ context.Context) ([]domain.App, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]domain.App, 0, len(r.apps))
	for _, app := range r.apps {
		out = append(out, *app)
	}
	return out, nil
}
func (r *e2eMemAppRepo) Update(_ context.Context, app *domain.App) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	clone := *app
	r.apps[app.ID] = &clone
	return nil
}
func (r *e2eMemAppRepo) Delete(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.apps, id)
	return nil
}

type e2eMemPermRepo struct {
	mu   sync.Mutex
	rows map[string][]domain.AppPermissionPoint
}

func (m *e2eMemPermRepo) List(_ context.Context, appID string) ([]domain.AppPermissionPoint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]domain.AppPermissionPoint(nil), m.rows[appID]...), nil
}
func (m *e2eMemPermRepo) Current(_ context.Context, appID string) (string, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var hash string
	var version int64
	for _, row := range m.rows[appID] {
		if row.Version > version {
			version, hash = row.Version, row.ManifestHash
		}
	}
	return hash, version, nil
}
func (m *e2eMemPermRepo) Apply(_ context.Context, in repository.AppPermissionApply) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]domain.AppPermissionPoint, 0, len(in.Points))
	for _, p := range in.Points {
		p.AppID, p.ManifestHash, p.Version = in.AppID, in.ManifestHash, in.Version
		out = append(out, p)
	}
	m.rows[in.AppID] = out
	return nil
}

type e2eMemDomainRepo struct {
	mu   sync.Mutex
	rows map[string]domain.AppVerifiedDomain
}

func (m *e2eMemDomainRepo) Get(_ context.Context, appID, name string) (*domain.AppVerifiedDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[appID+"|"+name]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return &row, nil
}
func (m *e2eMemDomainRepo) Save(_ context.Context, row domain.AppVerifiedDomain) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[row.AppID+"|"+row.Domain] = row
	return nil
}
func (m *e2eMemDomainRepo) UsableHosts(_ context.Context, appID string, now time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	grace := now.Add(-domainverify.GracePeriod)
	var hosts []string
	for _, row := range m.rows {
		if row.AppID == appID && row.ExpiresAt != nil && row.ExpiresAt.After(grace) &&
			(row.Status == service.DomainVerified || row.Status == service.DomainExpired) {
			hosts = append(hosts, row.Domain)
		}
	}
	return hosts, nil
}

type e2ePublishableFetcher struct {
	mu         sync.Mutex
	challenges map[string]string
}

func (f *e2ePublishableFetcher) Publish(host, challenge string) {
	f.mu.Lock()
	f.challenges[host] = challenge
	f.mu.Unlock()
}
func (f *e2ePublishableFetcher) Fetch(_ context.Context, host string) (domainverify.Document, error) {
	f.mu.Lock()
	ch := f.challenges[host]
	f.mu.Unlock()
	if ch == "" {
		return domainverify.Document{}, errors.New("not published yet")
	}
	return domainverify.Document{Resource: "https://" + host, IAMChallenge: ch}, nil
}

// TestE2ECombinedAppSelfServiceDomainVerifyAndPermissionPoints 经由真实 CombinedRouter
// 端到端串联应用自助面（权限点清单 + 两步域名验证）与管理面（已验证域名才允许登记自定义 audience）。
func TestE2ECombinedAppSelfServiceDomainVerifyAndPermissionPoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const tenantID = "t_e2e"

	apps := &e2eMemAppRepo{apps: map[string]*domain.App{
		"app-orders": {
			ID: "app-orders", TenantID: tenantID, Name: "Orders App",
			ClientID: "orders-client", Status: "active",
			ClientType: "confidential", TokenEndpointAuthMethod: "client_secret_basic",
			RedirectURIs: `["https://orders.e2e.example/cb"]`,
			GrantTypes:   `["authorization_code"]`,
			Scopes:       `["openid"]`,
		},
	}}
	auth := &e2eSelfAuth{
		tokens: map[string]*authpb.ValidateTokenResponse{
			"tok-orders":       {Valid: true, UserId: "svc_orders", TenantId: tenantID, ActorType: "service", ClientId: "orders-client"},
			"tok-other-app":    {Valid: true, UserId: "svc_other", TenantId: tenantID, ActorType: "service", ClientId: "other-client"},
			"tok-denied-admin": {Valid: true, UserId: "u_viewer", TenantId: tenantID, ActorType: "user", ClientId: "console"},
		},
		allowed: map[string]bool{"tok-denied-admin": false},
	}
	fetcher := &e2ePublishableFetcher{challenges: map[string]string{}}
	domainSvc := service.NewAppDomainService(&e2eMemDomainRepo{rows: map[string]domain.AppVerifiedDomain{}}, fetcher)
	permSvc := service.NewAppPermissionService(&e2eMemPermRepo{rows: map[string][]domain.AppPermissionPoint{}}, apps)
	appSvc := service.NewAppService(apps, domainSvc)

	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.AppSvc = appSvc
	adminRouter := handler.NewRouter(deps)
	selfRouter := appselfservice.NewRouter(auth, apps, permSvc, domainSvc)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = selfRouter.Shutdown(ctx)
	}()
	combined := handler.NewCombinedRouter(adminRouter, nil).WithAppSelfService(selfRouter)

	sendSelf := func(method, path, token, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-Tenant-ID", tenantID)
		req.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		w := httptest.NewRecorder()
		combined.ServeHTTP(w, req)
		return w
	}

	// 1. 合法应用自助注册权限点清单
	manifest := `{"manifest_version":"v1","points":[{"code":"orders:read","name":"读取订单","risk_level":"low"}]}`
	wPerm := sendSelf(http.MethodPut, "/api/v1/apps/app-orders/permission-points", "tok-orders", manifest)
	if wPerm.Code != http.StatusOK || !strings.Contains(wPerm.Body.String(), `"orders:read"`) {
		t.Fatalf("register permission points = %d %s", wPerm.Code, wPerm.Body.String())
	}

	// 2. 反枚举：其他应用与无权限管理员无论访问存在/不存在的应用一律 403
	for _, token := range []string{"tok-other-app", "tok-denied-admin"} {
		for _, id := range []string{"app-orders", "does-not-exist"} {
			w := sendSelf(http.MethodPut, "/api/v1/apps/"+id+"/permission-points", token, manifest)
			if w.Code != http.StatusForbidden {
				t.Fatalf("token=%s app=%s status=%d, want 403", token, id, w.Code)
			}
		}
	}

	// 3. 域名尚未验证前，管理面登记自定义 audience 必须被拒绝
	wUnverified := doJSON(t, combined, http.MethodPatch, "/api/v1/apps/app-orders",
		`{"resource_audiences":["https://orders.e2e.example"]}`, tenantID)
	if wUnverified.Code != http.StatusBadRequest {
		t.Fatalf("unverified audience update = %d %s, want 400", wUnverified.Code, wUnverified.Body.String())
	}

	// 4. 两步域名验证闭环：POST /verify -> 发布 RFC 9728 挑战 -> POST /verify/confirm -> GET /verify-status
	wStart := sendSelf(http.MethodPost, "/api/v1/apps/app-orders/domains/orders.e2e.example/verify", "tok-orders", "")
	if wStart.Code != http.StatusAccepted {
		t.Fatalf("start verify = %d %s", wStart.Code, wStart.Body.String())
	}
	var started service.DomainVerificationResult
	if err := json.Unmarshal(wStart.Body.Bytes(), &started); err != nil || started.Challenge == "" {
		t.Fatalf("start verify body = %s / %v", wStart.Body.String(), err)
	}
	fetcher.Publish("orders.e2e.example", started.Challenge)

	wConfirm := sendSelf(http.MethodPost, "/api/v1/apps/app-orders/domains/orders.e2e.example/verify/confirm", "tok-orders", "")
	if wConfirm.Code != http.StatusOK || !strings.Contains(wConfirm.Body.String(), `"verified"`) {
		t.Fatalf("confirm verify = %d %s", wConfirm.Code, wConfirm.Body.String())
	}
	wStatus := sendSelf(http.MethodGet, "/api/v1/apps/app-orders/domains/orders.e2e.example/verify-status", "tok-orders", "")
	if wStatus.Code != http.StatusOK || !strings.Contains(wStatus.Body.String(), `"verified"`) {
		t.Fatalf("verify status = %d %s", wStatus.Code, wStatus.Body.String())
	}

	// 5. 域名通过验证后，管理面登记自定义 audience 成功
	wVerified := doJSON(t, combined, http.MethodPatch, "/api/v1/apps/app-orders",
		`{"resource_audiences":["https://orders.e2e.example"]}`, tenantID)
	if wVerified.Code != http.StatusOK {
		t.Fatalf("verified audience update = %d %s, want 200", wVerified.Code, wVerified.Body.String())
	}
}

type e2ePermScopes struct {
	held map[string]bool
}

func (s e2ePermScopes) ResolveContext(_ context.Context, resource, _ string) (datascope.Scope, error) {
	if s.held[resource] {
		return datascope.Scope{TenantID: "t_rbac", TenantWide: true, Orgs: map[string]bool{}}, nil
	}
	return datascope.Scope{TenantID: "t_rbac", Orgs: map[string]bool{}}, nil
}
func (s e2ePermScopes) Resolve(ctx context.Context, _, resource, action string) (datascope.Scope, error) {
	return s.ResolveContext(ctx, resource, action)
}

// TestE2ECombinedGroupGrantInheritanceSupersetAndRevoke 经由真实 CombinedRouter
// 端到端验证统一 RoleAuthority 沿角色继承链执行权限超集拦截，以及组绑定的创建、查询、有效授权展开与撤销。
func TestE2ECombinedGroupGrantInheritanceSupersetAndRevoke(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const tenantID = "t_rbac"

	repo := repository.NewMemoryGroupGrantRepository()
	repo.Seed(
		domain.SCIMGroup{ID: "g-eng", TenantID: tenantID, DisplayName: "Engineering"},
		domain.Role{ID: "r-child", TenantID: tenantID, Code: "eng-reader", ScopeType: domain.ScopeTenant, ParentID: "r-parent"},
	)
	repo.SeedRole(domain.Role{ID: "r-parent", TenantID: tenantID, Code: "eng-admin", ScopeType: domain.ScopeTenant})
	repo.SeedRolePermissions("r-child", domain.Permission{
		ID: "p-read", TenantID: tenantID, Code: "user:read", Resource: "user", Action: "read", Effect: "allow",
	})
	repo.SeedRolePermissions("r-parent", domain.Permission{
		ID: "p-delete", TenantID: tenantID, Code: "user:delete", Resource: "user", Action: "delete", Effect: "allow",
	})

	buildCombined := func(scopes service.ScopeResolver) http.Handler {
		deps := fullRouterDeps(nil, nil, nil, nil, nil)
		deps.GroupGrantSvc = service.NewGroupGrantService(
			repo, groupGrantEffectiveStub{}, scopes,
			service.NewRoleAuthority(repo, repo, repo, scopes),
		)
		return handler.NewCombinedRouter(handler.NewRouter(deps), nil)
	}

	// 1. 仅持有子角色直接权限 user:read 的操作者无法绑定携带继承权限 user:delete 的角色（403）
	partial := buildCombined(e2ePermScopes{held: map[string]bool{
		"group-binding:create": true, "user:read": true,
	}})
	wDenied := doJSON(t, partial, http.MethodPost, "/api/v1/group-bindings",
		`{"group_id":"g-eng","role_id":"r-child"}`, tenantID)
	if wDenied.Code != http.StatusForbidden {
		t.Fatalf("partial superset create = %d %s, want 403", wDenied.Code, wDenied.Body.String())
	}

	// 2. 持有完整超集的操作者完成 创建 -> 列表 -> 有效授权查询 -> 撤销 -> 列表清空 闭环
	full := buildCombined(testsupport.TenantWideScope{})
	wCreate := doJSON(t, full, http.MethodPost, "/api/v1/group-bindings",
		`{"group_id":"g-eng","role_id":"r-child"}`, tenantID)
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("full superset create = %d %s, want 201", wCreate.Code, wCreate.Body.String())
	}
	var created struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(wCreate.Body.Bytes(), &created); err != nil || created.Data.ID == "" {
		t.Fatalf("create body = %s / %v", wCreate.Body.String(), err)
	}

	wEff := doJSON(t, full, http.MethodGet, "/api/v1/group-bindings/effective?group_id=g-eng", "", tenantID)
	if wEff.Code != http.StatusOK || !strings.Contains(wEff.Body.String(), `"reader"`) {
		t.Fatalf("effective grants = %d %s", wEff.Code, wEff.Body.String())
	}

	wRevoke := doJSON(t, full, http.MethodDelete, "/api/v1/group-bindings/"+created.Data.ID, "", tenantID)
	if wRevoke.Code != http.StatusNoContent {
		t.Fatalf("revoke = %d %s, want 204", wRevoke.Code, wRevoke.Body.String())
	}
	wList := doJSON(t, full, http.MethodGet, "/api/v1/group-bindings?group_id=g-eng", "", tenantID)
	if wList.Code != http.StatusOK || strings.Contains(wList.Body.String(), created.Data.ID) {
		t.Fatalf("list after revoke still contains binding: %d %s", wList.Code, wList.Body.String())
	}
}
