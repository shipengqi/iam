package service

import (
	"context"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// AnalyticsService 提供租户运营概览；租户只从上下文取，不信任客户端参数。
type AnalyticsService struct {
	repo repository.AnalyticsRepository
}

func NewAnalyticsService(repo repository.AnalyticsRepository) *AnalyticsService {
	return &AnalyticsService{repo: repo}
}

func (s *AnalyticsService) Overview(ctx context.Context, days int) (*domain.AnalyticsOverview, error) {
	tenantID, ok := domain.TenantIDFromContext(ctx)
	if !ok || tenantID == "" {
		return nil, response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil)
	}
	if days < 1 || days > 90 {
		days = 7
	}
	if s == nil || s.repo == nil {
		return nil, response.NewAPIError(response.CodeInternal, "analytics repository not configured", nil)
	}
	return s.repo.Overview(ctx, tenantID, days)
}
