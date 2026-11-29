package service

import (
	"context"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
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
	// 入口即 fail-closed：无租户上下文时返回 400，避免仓储层错误退化为 500。
	if _, err := db.ResolveTenant(ctx); err != nil {
		return nil, response.NewAPIError(response.CodeTenantMissing, "tenant context is required", nil)
	}
	if days < 1 || days > 90 {
		days = 7
	}
	if s == nil || s.repo == nil {
		return nil, response.NewAPIError(response.CodeInternal, "analytics repository not configured", nil)
	}
	return s.repo.Overview(ctx, days)
}
