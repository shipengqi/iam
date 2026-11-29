package service_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type fakeAnalyticsRepo struct {
	tenantID string
	days     int
	called   bool
}

func (f *fakeAnalyticsRepo) Overview(ctx context.Context, days int) (*domain.AnalyticsOverview, error) {
	tenantID, _ := domain.TenantIDFromContext(ctx)
	f.tenantID, f.days, f.called = tenantID, days, true
	return &domain.AnalyticsOverview{TenantID: tenantID, WindowDays: days}, nil
}

func TestAnalyticsServiceUsesTenantContextAndDefaultsDays(t *testing.T) {
	repo := &fakeAnalyticsRepo{}
	svc := service.NewAnalyticsService(repo)
	ctx := domain.WithTenant(context.Background(), "t_1")

	if _, err := svc.Overview(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if !repo.called || repo.tenantID != "t_1" || repo.days != 7 {
		t.Fatalf("repo call = %+v", repo)
	}
	if _, err := svc.Overview(ctx, 120); err != nil {
		t.Fatal(err)
	}
	if repo.days != 7 {
		t.Fatalf("out-of-range days = %d", repo.days)
	}
	if _, err := svc.Overview(ctx, 14); err != nil {
		t.Fatal(err)
	}
	if repo.days != 14 {
		t.Fatalf("valid days = %d", repo.days)
	}
}

func TestAnalyticsServiceRequiresTenant(t *testing.T) {
	svc := service.NewAnalyticsService(&fakeAnalyticsRepo{})
	_, err := svc.Overview(context.Background(), 7)
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeTenantMissing {
		t.Fatalf("expected TENANT_MISSING, got %v", err)
	}
}
