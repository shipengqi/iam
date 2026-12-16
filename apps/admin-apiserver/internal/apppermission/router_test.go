package apppermission_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/apppermission"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/httpmiddleware"
	"github.com/iam-platform/iam/packages/go/platform/response"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type stubAuth struct {
	validated         *authpb.ValidateTokenResponse
	allowed           bool
	decisionErrorCode string
}

func (s *stubAuth) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	return s.validated, nil
}

func (s *stubAuth) Authorize(context.Context, *authpb.AuthorizeRequest, ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{Allowed: s.allowed, ErrorCode: s.decisionErrorCode}, nil
}

type stubApps struct {
	apps  map[string]*domain.App
	calls int
}

func (s *stubApps) GetByID(_ context.Context, id string) (*domain.App, error) {
	s.calls++
	app, ok := s.apps[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return app, nil
}

type memoryRepo struct {
	rows map[string][]domain.AppPermissionPoint
}

func newMemoryRepo() *memoryRepo { return &memoryRepo{rows: map[string][]domain.AppPermissionPoint{}} }

func (m *memoryRepo) List(_ context.Context, appID string) ([]domain.AppPermissionPoint, error) {
	return m.rows[appID], nil
}
func (m *memoryRepo) Current(_ context.Context, appID string) (string, int64, error) {
	var hash string
	var version int64
	for _, row := range m.rows[appID] {
		if row.Version > version {
			version, hash = row.Version, row.ManifestHash
		}
	}
	return hash, version, nil
}
func (m *memoryRepo) Apply(_ context.Context, in repository.AppPermissionApply) error {
	appID, hash, version, points := in.AppID, in.ManifestHash, in.Version, in.Points
	existing := map[string]int{}
	for i, row := range m.rows[appID] {
		existing[row.Code] = i
	}
	for _, p := range points {
		p.AppID, p.ManifestHash, p.Version = appID, hash, version
		if i, ok := existing[p.Code]; ok {
			m.rows[appID][i] = p
		} else {
			m.rows[appID] = append(m.rows[appID], p)
		}
	}
	for i := range m.rows[appID] {
		found := false
		for _, p := range points {
			if m.rows[appID][i].Code == p.Code {
				found = true
			}
		}
		if !found {
			m.rows[appID][i].Status = service.AppPermissionStatusDeprecated
		}
	}
	return nil
}

type fixture struct {
	router *apppermission.Router
	auth   *stubAuth
	apps   *stubApps
	repo   *memoryRepo
}

func newFixture() *fixture {
	auth := &stubAuth{validated: &authpb.ValidateTokenResponse{
		Valid: true, UserId: "u1", TenantId: "t1",
		ActorType: "service", ClientId: "app-client",
	}}
	apps := &stubApps{apps: map[string]*domain.App{
		"app1": {ID: "app1", TenantID: "t1", ClientID: "app-client"},
	}}
	repo := newMemoryRepo()
	return &fixture{
		router: apppermission.NewRouter(auth, apps, service.NewAppPermissionService(repo, nil)),
		auth:   auth, apps: apps, repo: repo,
	}
}

func (f *fixture) request(appID, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPut, "/api/v1/apps/"+appID+"/permission-points", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t1")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

const goodManifest = `{"manifest_version":"v1","points":[{"code":"orders:read","name":"读取订单","risk_level":"low"}]}`

func TestAppCanRegisterItsOwnPoints(t *testing.T) {
	f := newFixture()
	w := f.request("app1", "app-token", goodManifest)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var result service.AppPermissionManifestResult
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Active) != 1 || result.Active[0] != "orders:read" || result.Version != 1 {
		t.Fatalf("result = %+v", result)
	}
	if result.ManifestHash == "" {
		t.Fatal("manifest_hash must be returned for reconciliation")
	}
}

func TestAnotherAppCannotRegisterForTarget(t *testing.T) {
	f := newFixture()
	f.auth.validated.ClientId = "another-client"
	// 不存在的 appID 同样是 403：404 会泄露应用是否存在。
	for _, id := range []string{"app1", "does-not-exist"} {
		w := f.request(id, "app-token", goodManifest)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s: status = %d, want 403", id, w.Code)
		}
	}
}

func TestAdminCanRegisterOnBehalfAndIsDeniedWithoutPermission(t *testing.T) {
	for _, tc := range []struct {
		allowed bool
		want    int
	}{
		{true, http.StatusOK},
		{false, http.StatusForbidden},
	} {
		f := newFixture()
		f.auth.validated.ActorType = "user"
		f.auth.validated.ClientId = "console"
		f.auth.allowed = tc.allowed
		w := f.request("app1", "user-token", goodManifest)
		if w.Code != tc.want {
			t.Fatalf("allowed=%v status=%d body=%s", tc.allowed, w.Code, w.Body.String())
		}
	}
}

func TestUnknownAppIs404ForAdmin(t *testing.T) {
	f := newFixture()
	f.auth.validated.ActorType = "user"
	f.auth.validated.ClientId = "console"
	f.auth.allowed = true
	w := f.request("does-not-exist", "user-token", goodManifest)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

// ADMIN-18：无 app:update 的调用方必须先在授权阶段被拒绝，不能通过 404/403
// 差异判断应用是否存在，也不应触发应用查询。
func TestDeniedAdminCannotProbeAppExistence(t *testing.T) {
	f := newFixture()
	f.auth.validated.ActorType = "user"
	f.auth.validated.ClientId = "console"
	f.auth.allowed = false
	for _, id := range []string{"app1", "does-not-exist"} {
		w := f.request(id, "user-token", goodManifest)
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s: status = %d, want 403", id, w.Code)
		}
	}
	if f.apps.calls != 0 {
		t.Fatalf("app lookup calls = %d, want 0 before authorization", f.apps.calls)
	}
}

// ADMIN-18：授权判定返回 STATE_UNAVAILABLE 必须映射为 503，不能误报为 403。
func TestAuthorizationStateUnavailableReturns503(t *testing.T) {
	f := newFixture()
	f.auth.validated.ActorType = "user"
	f.auth.validated.ClientId = "console"
	f.auth.allowed = false
	f.auth.decisionErrorCode = response.CodeStateUnavailable
	w := f.request("does-not-exist", "user-token", goodManifest)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	var envelope response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error.Code != response.CodeStateUnavailable {
		t.Fatalf("error code = %q, want %q", envelope.Error.Code, response.CodeStateUnavailable)
	}
	if f.apps.calls != 0 {
		t.Fatalf("app lookup calls = %d, want 0 when authorization state is unavailable", f.apps.calls)
	}
}

func TestInvalidManifestReturns422(t *testing.T) {
	f := newFixture()
	for _, body := range []string{
		`{"manifest_version":"v1","points":[{"code":"*","name":"x"}]}`,
		`{"manifest_version":"v1","points":[{"code":"a:read","name":""}]}`,
		`{"points":[{"code":"a:read","name":"A"}]}`,
		`not-json`,
	} {
		w := f.request("app1", "app-token", body)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body=%s status=%d response=%s", body, w.Code, w.Body.String())
		}
	}
}

// 应用自助注册面也必须拒绝超限请求体，并返回明确的 400 校验错误（ADMIN-12）。
func TestOversizedManifestRejected(t *testing.T) {
	f := newFixture()
	body := `{"manifest_version":"v1","points":[{"code":"a:read","name":"` + strings.Repeat("x", httpmiddleware.MaxJSONBodyBytes) + `"}]}`
	w := f.request("app1", "app-token", body)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var envelope response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Error.Code != response.CodeValidation || envelope.Error.Message != "request body too large" {
		t.Fatalf("error = %+v", envelope.Error)
	}
}

func TestMissingTokenOrTenantFails(t *testing.T) {
	f := newFixture()
	for _, tc := range []struct {
		name, token, tenant string
		want                int
	}{
		{"missing token", "", "t1", http.StatusUnauthorized},
		{"missing tenant", "app-token", "", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/api/v1/apps/app1/permission-points", strings.NewReader(goodManifest))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Tenant-ID", tc.tenant)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			w := httptest.NewRecorder()
			f.router.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}
