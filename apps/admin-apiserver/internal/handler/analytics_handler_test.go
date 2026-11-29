package handler_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	adminauth "github.com/iam-platform/iam/apps/admin-apiserver/internal/auth"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type analyticsRepoStub struct {
	days int
}

func (s *analyticsRepoStub) Overview(ctx context.Context, days int) (*domain.AnalyticsOverview, error) {
	s.days = days
	tenantID, _ := domain.TenantIDFromContext(ctx)
	return &domain.AnalyticsOverview{TenantID: tenantID, WindowDays: days, Users: domain.AnalyticsUserStats{Total: 3}}, nil
}

func TestAnalyticsOverviewEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	repo := &analyticsRepoStub{}
	router := handler.NewRouter(nil, nil, nil,
		func(r *handler.Router) {
			r.Engine().Use(func(c *gin.Context) {
				ctx := domain.WithTenant(domain.WithUser(context.Background(), "u1"), "t_analytics")
				c.Request = c.Request.WithContext(ctx)
				c.Set(adminauth.CtxUserID, "u1")
				c.Set(adminauth.CtxRoles, []string{adminauth.RoleSuperAdmin})
				c.Next()
			})
		},
		handler.WithAnalytics(service.NewAnalyticsService(repo)),
	)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/analytics/overview?days=30", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK || repo.days != 30 {
		t.Fatalf("status = %d, days = %d, body = %s", w.Code, repo.days, w.Body.String())
	}
	var env response.Envelope
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	data := env.Data.(map[string]any)
	if data["tenant_id"] != "t_analytics" || data["window_days"] != float64(30) {
		t.Fatalf("overview = %v", data)
	}
}
