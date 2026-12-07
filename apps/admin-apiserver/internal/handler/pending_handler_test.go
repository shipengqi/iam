package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type pendingRepoStub struct {
	deletion    repository.PendingCount
	unconfirmed repository.PendingCount
}

func (s *pendingRepoStub) CountDeletionRequests(context.Context) (repository.PendingCount, error) {
	return s.deletion, nil
}

func (s *pendingRepoStub) CountUnconfirmedAuthenticators(context.Context) (repository.PendingCount, error) {
	return s.unconfirmed, nil
}

func TestAnalyticsPendingEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := &pendingRepoStub{
		deletion: repository.PendingCount{Count: 2, EarliestAt: mustInstant(t, "2026-12-06T09:00:00Z")},
	}
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.PendingSvc = service.NewPendingService(repo)
	router := handler.NewRouter(deps)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/analytics/pending", nil)
	req = req.WithContext(domain.WithTenant(domain.WithUser(req.Context(), "u1"), "t_pending"))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data := env.Data.(map[string]any)
	items := data["items"].([]any)
	if len(items) != 1 || data["count"] != float64(1) {
		t.Fatalf("pending data = %v", data)
	}
	item := items[0].(map[string]any)
	if item["kind"] != service.PendingKindDeletionRequests || item["count"] != float64(2) {
		t.Fatalf("pending item = %v", item)
	}
	if item["earliest_at"] == nil {
		t.Fatalf("pending item has no earliest instant: %v", item)
	}
}

func TestAnalyticsPendingEndpointRequiresTenant(t *testing.T) {
	gin.SetMode(gin.TestMode)
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.PendingSvc = service.NewPendingService(&pendingRepoStub{})
	router := handler.NewRouter(deps)
	w := doJSON(t, router, http.MethodGet, "/api/v1/analytics/pending", "", "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env response.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Error.Code != response.CodeTenantMissing {
		t.Fatalf("error code = %q, want TENANT_MISSING", env.Error.Code)
	}
}

func mustInstant(t *testing.T, value string) (parsed time.Time) {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
