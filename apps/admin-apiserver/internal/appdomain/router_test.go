package appdomain_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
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
	mu   sync.Mutex
	rows map[string]domain.AppVerifiedDomain
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{rows: map[string]domain.AppVerifiedDomain{}}
}
func key(appID, name string) string { return appID + "|" + name }
func (m *memoryRepo) Get(_ context.Context, appID, name string) (*domain.AppVerifiedDomain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	row, ok := m.rows[key(appID, name)]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return &row, nil
}
func (m *memoryRepo) Save(_ context.Context, row domain.AppVerifiedDomain) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	apps   *stubApps
}

func newFixture() *fixture {
	return newFixtureWithFetcher(failingFetcher{})
}

func newFixtureWithFetcher(fetcher domainverify.Fetcher) *fixture {
	gin.SetMode(gin.TestMode)
	auth := &stubAuth{validated: &authpb.ValidateTokenResponse{
		Valid: true, UserId: "u1", TenantId: "t1", ActorType: "service", ClientId: "app-client",
	}}
	apps := &stubApps{apps: map[string]*domain.App{
		"app1": {ID: "app1", TenantID: "t1", ClientID: "app-client"},
	}}
	svc := service.NewAppDomainService(newMemoryRepo(), fetcher)
	return &fixture{router: appdomain.NewRouter(auth, apps, svc), auth: auth, apps: apps}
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

// ADMIN-18：无 app:update 的管理员必须先在授权阶段被拒绝，不能通过 404/403
// 差异枚举应用是否存在，也不应触发应用查询。
func TestDomainVerifyDeniedAdminCannotProbeAppExistence(t *testing.T) {
	f := newFixture()
	f.auth.validated.ActorType = "user"
	f.auth.validated.ClientId = "console"
	f.auth.allowed = false
	for _, appID := range []string{"app1", "does-not-exist"} {
		for _, method := range []string{http.MethodPost, http.MethodGet} {
			path := "/api/v1/apps/" + appID + "/domains/api.example.com/verify"
			if method == http.MethodGet {
				path += "-status"
			}
			w := f.request(method, path, "user-token")
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s %s: status = %d, want 403", method, appID, w.Code)
			}
		}
	}
	if f.apps.calls != 0 {
		t.Fatalf("app lookup calls = %d, want 0 before authorization", f.apps.calls)
	}
}

// ADMIN-18：授权判定返回 STATE_UNAVAILABLE 必须映射为 503，不能误报为 403。
func TestDomainVerifyAuthorizationStateUnavailableReturns503(t *testing.T) {
	f := newFixture()
	f.auth.validated.ActorType = "user"
	f.auth.validated.ClientId = "console"
	f.auth.allowed = false
	f.auth.decisionErrorCode = "STATE_UNAVAILABLE"
	w := f.request(http.MethodPost, "/api/v1/apps/does-not-exist/domains/api.example.com/verify", "user-token")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", w.Code, w.Body.String())
	}
	if f.apps.calls != 0 {
		t.Fatalf("app lookup calls = %d, want 0 when authorization state is unavailable", f.apps.calls)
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

func TestDomainVerifyBoundsConcurrentBackgroundVerifications(t *testing.T) {
	const (
		limit = 8
		total = 24
	)
	fetcher := &gateFetcher{
		started: make(chan struct{}, total),
		release: make(chan struct{}),
	}
	f := newFixtureWithFetcher(fetcher)

	var wg sync.WaitGroup
	codes := make(chan int, total)
	for i := 0; i < total; i++ {
		name := fmt.Sprintf("api%d.example.com", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := f.request(http.MethodPost, "/api/v1/apps/app1/domains/"+name+"/verify", "token")
			codes <- w.Code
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
		t.Fatalf("accepted = %d, busy = %d, want %d/%d", accepted, busy, limit, total-limit)
	}
	for i := 0; i < accepted; i++ {
		select {
		case <-fetcher.started:
		case <-time.After(2 * time.Second):
			t.Fatalf("background verification %d did not start", i)
		}
	}
	if got := fetcher.maxActive.Load(); got > limit {
		t.Fatalf("max concurrent verifications = %d, want <= %d", got, limit)
	}
	if got := fetcher.active.Load(); got != limit {
		t.Fatalf("active verifications = %d, want %d", got, limit)
	}

	close(fetcher.release)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := f.router.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown = %v", err)
	}
	if got := fetcher.calls.Load(); got != limit {
		t.Fatalf("fetch calls = %d, want %d", got, limit)
	}
}

func TestDomainVerifyShutdownCancelsAndStopsBackgroundWork(t *testing.T) {
	fetcher := &gateFetcher{started: make(chan struct{}, 1), waitCtx: true}
	f := newFixtureWithFetcher(fetcher)
	path := "/api/v1/apps/app1/domains/api.example.com/verify"

	w := f.request(http.MethodPost, path, "token")
	if w.Code != http.StatusAccepted {
		t.Fatalf("verify status = %d, body = %s", w.Code, w.Body.String())
	}
	select {
	case <-fetcher.started:
	case <-time.After(2 * time.Second):
		t.Fatal("background verification did not start")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := f.router.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown = %v", err)
	}
	if !fetcher.canceled.Load() {
		t.Fatal("shutdown did not cancel the background verification context")
	}

	before := fetcher.calls.Load()
	w = f.request(http.MethodPost, path, "token")
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("verify after shutdown status = %d, body = %s", w.Code, w.Body.String())
	}
	if got := fetcher.calls.Load(); got != before {
		t.Fatalf("fetch calls after shutdown = %d, want %d", got, before)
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

// 回归：两步 HTTP 域名验证闭环——首次 POST /verify 拿 challenge → 发布元数据 →
// 再次 POST /verify（幂等复用未过期 pending challenge）或 POST /verify/confirm 均能转为 verified。
func TestDomainVerifyTwoStepHTTPFlow(t *testing.T) {
	t.Run("confirm endpoint completes after publish", func(t *testing.T) {
		fetcher := &publishableFetcher{}
		f := newFixtureWithFetcher(fetcher)
		base := "/api/v1/apps/app1/domains/orders.example.com"

		// 1) 首次申请 challenge（元数据尚未发布，后台拉取失败，状态保持 pending）
		w1 := f.request(http.MethodPost, base+"/verify", "token")
		if w1.Code != http.StatusAccepted {
			t.Fatalf("start status = %d body = %s", w1.Code, w1.Body.String())
		}
		var startResp service.DomainVerificationResult
		if err := json.Unmarshal(w1.Body.Bytes(), &startResp); err != nil || startResp.Challenge == "" {
			t.Fatalf("start resp = %s / %v", w1.Body.String(), err)
		}

		// 2) 调用方在域名上发布 challenge，随后调 /verify/confirm 同步完成验证
		fetcher.Publish(startResp.Challenge)
		w2 := f.request(http.MethodPost, base+"/verify/confirm", "token")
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

		w1 := f.request(http.MethodPost, base+"/verify", "token")
		var first service.DomainVerificationResult
		_ = json.Unmarshal(w1.Body.Bytes(), &first)
		if first.Challenge == "" {
			t.Fatalf("missing first challenge: %s", w1.Body.String())
		}

		fetcher.Publish(first.Challenge)
		w2 := f.request(http.MethodPost, base+"/verify", "token")
		var second service.DomainVerificationResult
		_ = json.Unmarshal(w2.Body.Bytes(), &second)
		if second.Challenge != first.Challenge {
			t.Fatalf("re-post overwrote pending challenge: %q vs %q", second.Challenge, first.Challenge)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := f.router.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		wStatus := f.request(http.MethodGet, base+"/verify-status", "token")
		var statusResp service.DomainVerificationResult
		_ = json.Unmarshal(wStatus.Body.Bytes(), &statusResp)
		if statusResp.Status != service.DomainVerified {
			t.Fatalf("status after re-post = %+v, want verified", statusResp)
		}
	})
}
