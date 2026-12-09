package appdomain_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/appdomain"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/domainverify"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type stubAuth struct {
	validated *authpb.ValidateTokenResponse
	allowed   bool
}

func (s *stubAuth) ValidateToken(context.Context, *authpb.ValidateTokenRequest, ...grpc.CallOption) (*authpb.ValidateTokenResponse, error) {
	return s.validated, nil
}
func (s *stubAuth) Authorize(context.Context, *authpb.AuthorizeRequest, ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{Allowed: s.allowed}, nil
}

type stubApps struct{ apps map[string]*domain.App }

func (s *stubApps) GetByID(_ context.Context, id string) (*domain.App, error) {
	app, ok := s.apps[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return app, nil
}

type memoryRepo struct {
	rows map[string]domain.AppVerifiedDomain
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{rows: map[string]domain.AppVerifiedDomain{}}
}
func key(appID, name string) string { return appID + "|" + name }
func (m *memoryRepo) Get(_ context.Context, appID, name string) (*domain.AppVerifiedDomain, error) {
	row, ok := m.rows[key(appID, name)]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return &row, nil
}
func (m *memoryRepo) Save(_ context.Context, row domain.AppVerifiedDomain) error {
	m.rows[key(row.AppID, row.Domain)] = row
	return nil
}
func (m *memoryRepo) UsableHosts(context.Context, string, time.Time) ([]string, error) {
	return nil, nil
}
func (m *memoryRepo) Due(context.Context, time.Time, int) ([]domain.AppVerifiedDomain, error) {
	return nil, nil
}
func (m *memoryRepo) Advance(context.Context, time.Time) error { return nil }

type failingFetcher struct{}

func (failingFetcher) Fetch(context.Context, string) (domainverify.Document, error) {
	return domainverify.Document{}, errors.New("no network in test")
}

type fixture struct {
	router *appdomain.Router
	auth   *stubAuth
}

func newFixture() *fixture {
	gin.SetMode(gin.TestMode)
	auth := &stubAuth{validated: &authpb.ValidateTokenResponse{
		Valid: true, UserId: "u1", TenantId: "t1", ActorType: "service", ClientId: "app-client",
	}}
	apps := &stubApps{apps: map[string]*domain.App{
		"app1": {ID: "app1", TenantID: "t1", ClientID: "app-client"},
	}}
	svc := service.NewAppDomainService(newMemoryRepo(), failingFetcher{})
	return &fixture{router: appdomain.NewRouter(auth, apps, svc), auth: auth}
}

func (f *fixture) request(method, path, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("X-Tenant-ID", "t1")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

func TestDomainVerifySelfServiceBoundary(t *testing.T) {
	f := newFixture()
	path := "/api/v1/apps/app1/domains/api.example.com/verify"

	w := f.request(http.MethodPost, path, "token")
	if w.Code != http.StatusAccepted {
		t.Fatalf("own app status = %d, body = %s", w.Code, w.Body.String())
	}
	var body service.DomainVerificationResult
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Status != service.DomainPending || body.Challenge == "" {
		t.Fatalf("body = %s / %v", w.Body.String(), err)
	}

	f.auth.validated.ClientId = "other-client"
	w = f.request(http.MethodPost, path, "token")
	if w.Code != http.StatusForbidden {
		t.Fatalf("other app status = %d, body = %s", w.Code, w.Body.String())
	}

	f.auth.validated.ClientId = "app-client"
	f.auth.validated.ActorType = "user"
	f.auth.allowed = false
	w = f.request(http.MethodPost, path, "token")
	if w.Code != http.StatusForbidden {
		t.Fatalf("admin without app:update status = %d", w.Code)
	}
	f.auth.allowed = true
	w = f.request(http.MethodPost, path, "token")
	if w.Code != http.StatusAccepted {
		t.Fatalf("admin with app:update status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestDomainVerifyRequiresTokenAndTenant(t *testing.T) {
	f := newFixture()
	path := "/api/v1/apps/app1/domains/api.example.com/verify"
	w := f.request(http.MethodPost, path, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", w.Code)
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer token")
	w = httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	if w.Code == http.StatusOK {
		t.Fatal("missing tenant must not return 200")
	}
}
