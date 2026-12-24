package appselfservice_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/appselfservice"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/domainverify"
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

type memoryPermRepo struct {
	rows map[string][]domain.AppPermissionPoint
}

func newMemoryPermRepo() *memoryPermRepo {
	return &memoryPermRepo{rows: map[string][]domain.AppPermissionPoint{}}
}

func (m *memoryPermRepo) List(_ context.Context, appID string) ([]domain.AppPermissionPoint, error) {
	return m.rows[appID], nil
}
func (m *memoryPermRepo) Current(_ context.Context, appID string) (string, int64, error) {
	var hash string
	var version int64
	for _, row := range m.rows[appID] {
		if row.Version > version {
			version, hash = row.Version, row.ManifestHash
		}
	}
	return hash, version, nil
}
func (m *memoryPermRepo) Apply(_ context.Context, in repository.AppPermissionApply) error {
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

type memoryDomainRepo struct {
	mu   sync.Mutex
	rows map[string]domain.AppVerifiedDomain
}

func newMemoryDomainRepo() *memoryDomainRepo {
	return &memoryDomainRepo{rows: map[string]domain.AppVerifiedDomain{}}
}
func domainKey(appID, name string) string { return appID + "|" + name }
func (m *memoryDomainRepo) Get(_ context.Context, appID, name string) (*domain.AppVerifiedDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[domainKey(appID, name)]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return &row, nil
}
func (m *memoryDomainRepo) Save(_ context.Context, row domain.AppVerifiedDomain) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rows[domainKey(row.AppID, row.Domain)] = row
	return nil
}
func (m *memoryDomainRepo) UsableHosts(context.Context, string, time.Time) ([]string, error) {
	return nil, nil
}

type failingFetcher struct{}

func (failingFetcher) Fetch(context.Context, string) (domainverify.Document, error) {
	return domainverify.Document{}, errors.New("no network in test")
}

type fixture struct {
	router *appselfservice.Router
	auth   *stubAuth
	apps   *stubApps
}

func newFixture() *fixture { return newFixtureWithFetcher(failingFetcher{}) }

func newFixtureWithFetcher(fetcher domainverify.Fetcher) *fixture {
	gin.SetMode(gin.TestMode)
	auth := &stubAuth{validated: &authpb.ValidateTokenResponse{
		Valid: true, UserId: "u1", TenantId: "t1", ActorType: "service", ClientId: "app-client",
	}}
	apps := &stubApps{apps: map[string]*domain.App{
		"app1": {ID: "app1", TenantID: "t1", ClientID: "app-client"},
	}}
	permSvc := service.NewAppPermissionService(newMemoryPermRepo(), nil)
	domainSvc := service.NewAppDomainService(newMemoryDomainRepo(), fetcher)
	return &fixture{
		router: appselfservice.NewRouter(auth, apps, permSvc, domainSvc),
		auth:   auth, apps: apps,
	}
}

func (f *fixture) request(method, path, token, body string) *httptest.ResponseRecorder {
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	var req *http.Request
	if reader != nil {
		req = httptest.NewRequest(method, path, reader)
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	req.Header.Set("X-Tenant-ID", "t1")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}

const goodManifest = `{"manifest_version":"v1","points":[{"code":"orders:read","name":"读取订单","risk_level":"low"}]}`

func TestSharedCallerAuthorizationBoundaryAcrossEndpoints(t *testing.T) {
	endpoints := []struct {
		name   string
		method string
		path   func(appID string) string
		body   string
		okCode int
	}{
		{"permission-points", http.MethodPut, func(id string) string { return "/api/v1/apps/" + id + "/permission-points" }, goodManifest, http.StatusOK},
		{"domain-verify", http.MethodPost, func(id string) string { return "/api/v1/apps/" + id + "/domains/api.example.com/verify" }, "", http.StatusAccepted},
	}

	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			// 1) 应用自身 token 通过
			f := newFixture()
			if w := f.request(ep.method, ep.path("app1"), "app-token", ep.body); w.Code != ep.okCode {
				t.Fatalf("own app status = %d, want %d, body = %s", w.Code, ep.okCode, w.Body.String())
			}

			// 2) 其他应用无论目标存在与否一律 403（反枚举）
			f.auth.validated.ClientId = "other-client"
			for _, id := range []string{"app1", "does-not-exist"} {
				if w := f.request(ep.method, ep.path(id), "app-token", ep.body); w.Code != http.StatusForbidden {
					t.Fatalf("other app %s status = %d, want 403", id, w.Code)
				}
			}

			// 3) 无 app:update 的管理员先被拒绝，不触发应用查询
			f = newFixture()
			f.auth.validated.ActorType = "user"
			f.auth.validated.ClientId = "console"
			f.auth.allowed = false
			for _, id := range []string{"app1", "does-not-exist"} {
				if w := f.request(ep.method, ep.path(id), "user-token", ep.body); w.Code != http.StatusForbidden {
					t.Fatalf("denied admin %s status = %d, want 403", id, w.Code)
				}
			}
			if f.apps.calls != 0 {
				t.Fatalf("app lookup calls = %d, want 0 before authorization", f.apps.calls)
			}

			// 4) 授权判定 STATE_UNAVAILABLE → 503 且不查库
			f.auth.decisionErrorCode = response.CodeStateUnavailable
			if w := f.request(ep.method, ep.path("does-not-exist"), "user-token", ep.body); w.Code != http.StatusServiceUnavailable {
				t.Fatalf("state unavailable status = %d, want 503", w.Code)
			}
			if f.apps.calls != 0 {
				t.Fatalf("app lookup calls = %d, want 0 when state unavailable", f.apps.calls)
			}

			// 5) 有 app:update 的管理员：目标存在通过，不存在 404
			f.auth.decisionErrorCode = ""
			f.auth.allowed = true
			if w := f.request(ep.method, ep.path("app1"), "user-token", ep.body); w.Code != ep.okCode {
				t.Fatalf("allowed admin status = %d, want %d", w.Code, ep.okCode)
			}
			if w := f.request(ep.method, ep.path("does-not-exist"), "user-token", ep.body); w.Code != http.StatusNotFound {
				t.Fatalf("unknown app for admin status = %d, want 404", w.Code)
			}

			// 6) 缺失 token → 401，缺失 X-Tenant-ID → 400
			if w := f.request(ep.method, ep.path("app1"), "", ep.body); w.Code != http.StatusUnauthorized {
				t.Fatalf("missing token status = %d, want 401", w.Code)
			}
			req := httptest.NewRequest(ep.method, ep.path("app1"), strings.NewReader(ep.body))
			req.Header.Set("Authorization", "Bearer app-token")
			w := httptest.NewRecorder()
			f.router.ServeHTTP(w, req)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("missing tenant status = %d, want 400", w.Code)
			}
		})
	}
}

func TestPermissionPointsManifestValidationAndBodyLimit(t *testing.T) {
	f := newFixture()
	w := f.request(http.MethodPut, "/api/v1/apps/app1/permission-points", "app-token", goodManifest)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}
	var result service.AppPermissionManifestResult
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Version != 1 || result.ManifestHash == "" {
		t.Fatalf("result = %+v / %v", result, err)
	}

	for _, bad := range []string{
		`{"manifest_version":"v1","points":[{"code":"*","name":"x"}]}`,
		`{"manifest_version":"v1","points":[{"code":"a:read","name":""}]}`,
		`{"points":[{"code":"a:read","name":"A"}]}`,
		`not-json`,
	} {
		if w := f.request(http.MethodPut, "/api/v1/apps/app1/permission-points", "app-token", bad); w.Code != http.StatusBadRequest {
			t.Fatalf("bad body %s status = %d, want 400", bad, w.Code)
		}
	}

	oversized := `{"manifest_version":"v1","points":[{"code":"a:read","name":"` + strings.Repeat("x", httpmiddleware.MaxJSONBodyBytes) + `"}]}`
	w = f.request(http.MethodPut, "/api/v1/apps/app1/permission-points", "app-token", oversized)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("oversized status = %d, want 400", w.Code)
	}
	var envelope response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || envelope.Error.Message != "request body too large" {
		t.Fatalf("oversized envelope = %+v / %v", envelope, err)
	}
}

type gateFetcher struct {
	started   chan struct{}
	release   chan struct{}
	waitCtx   bool
	active    atomic.Int32
	maxActive atomic.Int32
	calls     atomic.Int32
	canceled  atomic.Bool
}

func (f *gateFetcher) Fetch(ctx context.Context, _ string) (domainverify.Document, error) {
	active := f.active.Add(1)
	for {
		max := f.maxActive.Load()
		if active <= max || f.maxActive.CompareAndSwap(max, active) {
			break
		}
	}
	defer f.active.Add(-1)
	f.calls.Add(1)
	if f.started != nil {
		f.started <- struct{}{}
	}
	if f.waitCtx {
		<-ctx.Done()
		f.canceled.Store(true)
		return domainverify.Document{}, ctx.Err()
	}
	if f.release != nil {
		select {
		case <-f.release:
		case <-ctx.Done():
			f.canceled.Store(true)
			return domainverify.Document{}, ctx.Err()
		}
	}
	return domainverify.Document{}, errors.New("no metadata in gate")
}

func TestDomainVerifyBoundsConcurrencyAndGracefulShutdown(t *testing.T) {
	const (
		limit = 8
		total = 24
	)
	fetcher := &gateFetcher{started: make(chan struct{}, total), release: make(chan struct{})}
	f := newFixtureWithFetcher(fetcher)

	var wg sync.WaitGroup
	codes := make(chan int, total)
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("api%d.example.com", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- f.request(http.MethodPost, "/api/v1/apps/app1/domains/"+name+"/verify", "token", "").Code
		}()
	}
	wg.Wait()
	close(codes)

	accepted, busy := 0, 0
	for code := range codes {
		switch code {
		case http.StatusAccepted:
			accepted++
		case http.StatusServiceUnavailable:
			busy++
		default:
			t.Fatalf("unexpected status = %d", code)
		}
	}
	if accepted != limit || busy != total-limit {
		t.Fatalf("accepted=%d busy=%d, want %d/%d", accepted, busy, limit, total-limit)
	}
	for i := 0; i < accepted; i++ {
		<-fetcher.started
	}
	if got := fetcher.maxActive.Load(); got > limit {
		t.Fatalf("max concurrent verifications = %d, want <= %d", got, limit)
	}
	close(fetcher.release)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := f.router.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown = %v", err)
	}

	// Shutdown cancels in-flight work and refuses new verification starts.
	waitFetcher := &gateFetcher{started: make(chan struct{}, 1), waitCtx: true}
	f2 := newFixtureWithFetcher(waitFetcher)
	path := "/api/v1/apps/app1/domains/api.example.com/verify"
	if w := f2.request(http.MethodPost, path, "token", ""); w.Code != http.StatusAccepted {
		t.Fatalf("status = %d", w.Code)
	}
	<-waitFetcher.started
	if err := f2.router.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown = %v", err)
	}
	if !waitFetcher.canceled.Load() {
		t.Fatal("shutdown did not cancel background verification")
	}
	if w := f2.request(http.MethodPost, path, "token", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("after shutdown status = %d, want 503", w.Code)
	}
}

type publishableFetcher struct {
	mu        sync.Mutex
	challenge string
}

func (p *publishableFetcher) Publish(challenge string) {
	p.mu.Lock()
	p.challenge = challenge
	p.mu.Unlock()
}

func (p *publishableFetcher) Fetch(_ context.Context, host string) (domainverify.Document, error) {
	p.mu.Lock()
	ch := p.challenge
	p.mu.Unlock()
	if ch == "" {
		return domainverify.Document{}, errors.New("challenge not published yet")
	}
	return domainverify.Document{Resource: "https://" + host, IAMChallenge: ch}, nil
}

func TestDomainVerifyTwoStepHTTPFlow(t *testing.T) {
	t.Run("confirm completes after publish", func(t *testing.T) {
		fetcher := &publishableFetcher{}
		f := newFixtureWithFetcher(fetcher)
		base := "/api/v1/apps/app1/domains/orders.example.com"

		w1 := f.request(http.MethodPost, base+"/verify", "token", "")
		if w1.Code != http.StatusAccepted {
			t.Fatalf("start status = %d body = %s", w1.Code, w1.Body.String())
		}
		var startResp service.DomainVerificationResult
		if err := json.Unmarshal(w1.Body.Bytes(), &startResp); err != nil || startResp.Challenge == "" {
			t.Fatalf("start resp = %s / %v", w1.Body.String(), err)
		}

		fetcher.Publish(startResp.Challenge)
		w2 := f.request(http.MethodPost, base+"/verify/confirm", "token", "")
		if w2.Code != http.StatusOK {
			t.Fatalf("confirm status = %d body = %s", w2.Code, w2.Body.String())
		}
		var confirmResp service.DomainVerificationResult
		if err := json.Unmarshal(w2.Body.Bytes(), &confirmResp); err != nil || confirmResp.Status != service.DomainVerified {
			t.Fatalf("confirm resp = %+v / %v", confirmResp, err)
		}
	})

	t.Run("re-posting verify reuses unexpired pending challenge", func(t *testing.T) {
		fetcher := &publishableFetcher{}
		f := newFixtureWithFetcher(fetcher)
		base := "/api/v1/apps/app1/domains/billing.example.com"

		w1 := f.request(http.MethodPost, base+"/verify", "token", "")
		var first service.DomainVerificationResult
		_ = json.Unmarshal(w1.Body.Bytes(), &first)
		if first.Challenge == "" {
			t.Fatalf("missing challenge: %s", w1.Body.String())
		}
		fetcher.Publish(first.Challenge)
		w2 := f.request(http.MethodPost, base+"/verify", "token", "")
		var second service.DomainVerificationResult
		_ = json.Unmarshal(w2.Body.Bytes(), &second)
		if second.Challenge != first.Challenge {
			t.Fatalf("re-post overwrote challenge: %q vs %q", second.Challenge, first.Challenge)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := f.router.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		wStatus := f.request(http.MethodGet, base+"/verify-status", "token", "")
		var statusResp service.DomainVerificationResult
		_ = json.Unmarshal(wStatus.Body.Bytes(), &statusResp)
		if statusResp.Status != service.DomainVerified {
			t.Fatalf("status = %+v, want verified", statusResp)
		}
	})
}
