package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/configwire"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// BrandingService 是品牌草稿/发布的唯一规则点：wire 校验、默认值补齐、版本推进
// 和审计事实都藏在实现里。调用方只需给出可信租户与原始 JSON，不需要知道表结构、
// 草稿与已发布列的区分，也不需要自己拼装审计事件。
//
// 默认值、逐字段回落与 wire 形状由 platform/tenantbranding 独占；本 module 只
// 额外负责「写方向」的严格校验与版本推进。
type BrandingService struct {
	repo     repository.BrandingRepository
	recorder brandingRecorder
}

// brandingRecorder 由 uow.Store 满足；单测用同接口的记录器替身。
type brandingRecorder interface {
	Record(ctx context.Context, action string, affected []string, fn func(context.Context) error) error
}

func NewBrandingService(repo repository.BrandingRepository, recorder brandingRecorder) *BrandingService {
	return &BrandingService{repo: repo, recorder: recorder}
}

func viewFromRow(tenantID, config string, draftVersion int, publishedAt *time.Time) (tenantbranding.View, string, error) {
	cfg, normalized, err := tenantbranding.Normalize(tenantID, config)
	if err != nil {
		return tenantbranding.View{}, "", err
	}
	view := tenantbranding.View{Config: cfg, DraftVersion: draftVersion}
	if publishedAt != nil {
		view.PublishedAt = publishedAt.UTC().Format(time.RFC3339)
	}
	return view, normalized, nil
}

// Get 返回管理端草稿视图：优先草稿，草稿为空时回落到已发布配置，都没有则用默认值。
func (s *BrandingService) Get(ctx context.Context, tenantID string) (*tenantbranding.View, error) {
	row, err := s.repo.Get(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	config := row.DraftJSON
	if strings.TrimSpace(config) == "" {
		config = row.ConfigJSON
	}
	view, _, err := viewFromRow(tenantID, config, row.DraftVersion, row.PublishedAt)
	if err != nil {
		return nil, err
	}
	return &view, nil
}

// SaveDraft 校验并原子写入草稿版本；写入与审计事实在同一事务内提交。
func (s *BrandingService) SaveDraft(ctx context.Context, tenantID string, raw []byte) (*tenantbranding.View, error) {
	cfg, normalized, err := configwire.DecodeBrandingDraft(tenantID, raw)
	if err != nil {
		return nil, err
	}
	view := tenantbranding.View{Config: cfg}
	if s.recorder == nil {
		return nil, fmt.Errorf("branding: recorder is not configured")
	}
	err = s.recorder.Record(ctx, "branding.draft_saved", []string{tenantID}, func(tx context.Context) error {
		return s.repo.SaveDraft(tx, tenantID, normalized)
	})
	if err != nil {
		return nil, err
	}
	row, err := s.repo.Get(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	view.DraftVersion = row.DraftVersion
	if row.PublishedAt != nil {
		view.PublishedAt = row.PublishedAt.UTC().Format(time.RFC3339)
	}
	return &view, nil
}

// brandingPublishAttempts 是发布代次冲突后的重读重试上限。
const brandingPublishAttempts = 3

// Publish 把当前草稿提升为已发布版本。首次发布保留 version=1，此后每次 +1；
// 草稿版本不重置，保留编辑历史。品牌不改变授权，故不递增 policy_version。
//
// 版本号在写事务外计算，因此必须在事务内核对期望代次：并发发布先行时
// 仓储返回 ErrVersionConflict，这里重读草稿与代次后重试，绝不把两次发布
// 算成同一个版本号（ADMIN-19）。
func (s *BrandingService) Publish(ctx context.Context, tenantID string) (*tenantbranding.View, error) {
	if s.recorder == nil {
		return nil, fmt.Errorf("branding: recorder is not configured")
	}
	for attempt := 0; attempt < brandingPublishAttempts; attempt++ {
		view, err := s.publishOnce(ctx, tenantID)
		if errors.Is(err, repository.ErrVersionConflict) {
			continue
		}
		return view, err
	}
	return nil, response.NewAPIError(response.CodeConflict, "branding was published concurrently; retry", nil)
}

func (s *BrandingService) publishOnce(ctx context.Context, tenantID string) (*tenantbranding.View, error) {
	row, err := s.repo.Get(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(row.DraftJSON) == "" {
		return nil, response.NewAPIError(response.CodeConflict, "no branding draft to publish", nil)
	}
	view, config, err := viewFromRow(tenantID, row.DraftJSON, row.DraftVersion, row.PublishedAt)
	if err != nil {
		return nil, err
	}
	version := row.Version
	if version < 1 {
		version = 1
	}
	if row.PublishedAt != nil {
		version++
	}
	now := time.Now().UTC()
	err = s.recorder.Record(ctx, "branding.publish", []string{tenantID}, func(tx context.Context) error {
		return s.repo.Publish(tx, tenantID, config, row.Version, version, now)
	})
	if err != nil {
		return nil, err
	}
	view.PublishedAt = now.Format(time.RFC3339)
	return &view, nil
}
