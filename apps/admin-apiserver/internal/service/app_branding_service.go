package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/configwire"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/brandresolve"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// AppBrandingView 是管理端视图：当前覆盖内容 + 版本事实 + 服务端算好的完整预览。
// 预览走 brandresolve，控制台只渲染，不自行合并。
type AppBrandingView struct {
	Overlay         appbranding.Overlay   `json:"overlay"`
	DraftVersion    int                   `json:"draftVersion"`
	PublishedAt     string                `json:"publishedAt"`
	Resolved        tenantbranding.Config `json:"resolved"`
	VerifiedDomains []string              `json:"verifiedDomains"`
}

type appBrandingRecorder interface {
	Record(ctx context.Context, action string, affected []string, fn func(context.Context) error) error
}

// verifiedDomainSource 只提供控制台标记用的已验证主机名；
// 该标记失败不影响品牌读写与预览，因此不进入必需依赖。
type verifiedDomainSource interface {
	VerifiedDomains(ctx context.Context, tenantID, appID string) ([]string, error)
}

// appOwner 校验 appID 是否属于当前租户；仓储实现以 db.QueryTenant 强制隔离。
type appOwner interface {
	AppExists(ctx context.Context, tenantID, appID string) (bool, error)
}

// previewSource 只服务于管理端预览：把正在编辑的覆盖内容交给同一个 resolver，
// 不引入第二套合并规则，也不影响公开端点读取的已发布状态。
type previewSource struct{ overlay appbranding.Overlay }

func (p previewSource) PublishedByClientID(
	context.Context, string, string,
) (appbranding.Overlay, bool, error) {
	if p.overlay.ProductName == "" && p.overlay.LogoURL == "" && p.overlay.FaviconURL == "" &&
		p.overlay.PrimaryColor == "" && (p.overlay.Login == nil || len(p.overlay.Login.Copy) == 0) {
		return appbranding.Overlay{}, false, nil
	}
	return p.overlay, true, nil
}

// AppBrandingService 是应用品牌写方向的唯一规则点：应用归属、严格校验、
// 草稿/发布版本推进与审计事实都收在这里。发布不改授权，绝不递增 policy_version。
type AppBrandingService struct {
	repo     repository.AppBrandingRepository
	apps     appOwner
	brands   tenantbranding.Reader
	recorder appBrandingRecorder
}

func NewAppBrandingService(
	repo repository.AppBrandingRepository,
	apps appOwner,
	brands tenantbranding.Reader,
	recorder appBrandingRecorder,
) *AppBrandingService {
	return &AppBrandingService{repo: repo, apps: apps, brands: brands, recorder: recorder}
}

func (s *AppBrandingService) ensureApp(ctx context.Context, tenantID, appID string) error {
	if s.apps == nil {
		return fmt.Errorf("app branding: app ownership check is not configured")
	}
	exists, err := s.apps.AppExists(ctx, tenantID, appID)
	if err != nil {
		return err
	}
	if !exists {
		// 跨租户与不存在同义，不泄漏其他租户的应用是否存在。
		return response.NewAPIError(response.CodeNotFound, "app not found", nil)
	}
	return nil
}

func (s *AppBrandingService) verifiedDomains(ctx context.Context, tenantID, appID string) []string {
	source, ok := s.apps.(verifiedDomainSource)
	if !ok {
		return nil
	}
	domains, err := source.VerifiedDomains(ctx, tenantID, appID)
	if err != nil {
		return nil
	}
	return domains
}

func (s *AppBrandingService) preview(
	ctx context.Context, tenantID string, overlay appbranding.Overlay,
) (tenantbranding.Config, error) {
	if s.brands == nil {
		return tenantbranding.Config{}, fmt.Errorf("app branding: tenant branding reader is not configured")
	}
	resolver, err := brandresolve.New(s.brands, previewSource{overlay: overlay})
	if err != nil {
		return tenantbranding.Config{}, err
	}
	return resolver.Resolve(ctx, tenantID, "preview")
}

func overlayFromRow(row *domain.AppBranding) (appbranding.Overlay, error) {
	config := row.DraftJSON
	if strings.TrimSpace(config) == "" {
		config = row.ConfigJSON
	}
	overlay, _, err := appbranding.NormalizeOverlay(config)
	return overlay, err
}

func viewFromAppRow(
	row *domain.AppBranding, overlay appbranding.Overlay, resolved tenantbranding.Config, verified []string,
) *AppBrandingView {
	view := &AppBrandingView{
		Overlay: overlay, DraftVersion: row.DraftVersion, Resolved: resolved, VerifiedDomains: verified,
	}
	if row.PublishedAt != nil {
		view.PublishedAt = row.PublishedAt.UTC().Format(time.RFC3339)
	}
	return view
}

// Get 返回当前覆盖内容与服务端算好的预览；草稿为空时回落到已发布覆盖。
func (s *AppBrandingService) Get(ctx context.Context, tenantID, appID string) (*AppBrandingView, error) {
	if err := s.ensureApp(ctx, tenantID, appID); err != nil {
		return nil, err
	}
	row, err := s.repo.Get(ctx, tenantID, appID)
	if err != nil {
		return nil, err
	}
	overlay, err := overlayFromRow(row)
	if err != nil {
		return nil, err
	}
	resolved, err := s.preview(ctx, tenantID, overlay)
	if err != nil {
		return nil, err
	}
	return viewFromAppRow(row, overlay, resolved, s.verifiedDomains(ctx, tenantID, appID)), nil
}

// SaveDraft 校验并原子写入草稿；写入与审计事实在同一事务内提交。
func (s *AppBrandingService) SaveDraft(
	ctx context.Context, tenantID, appID string, raw []byte,
) (*AppBrandingView, error) {
	if err := s.ensureApp(ctx, tenantID, appID); err != nil {
		return nil, err
	}
	overlay, normalized, err := configwire.DecodeAppBrandingDraft(raw)
	if err != nil {
		return nil, err
	}
	if s.recorder == nil {
		return nil, fmt.Errorf("app branding: recorder is not configured")
	}
	if err := s.recorder.Record(ctx, "app_branding.draft_saved", []string{appID}, func(tx context.Context) error {
		return s.repo.SaveDraft(tx, tenantID, appID, normalized)
	}); err != nil {
		return nil, err
	}
	row, err := s.repo.Get(ctx, tenantID, appID)
	if err != nil {
		return nil, err
	}
	resolved, err := s.preview(ctx, tenantID, overlay)
	if err != nil {
		return nil, err
	}
	return viewFromAppRow(row, overlay, resolved, s.verifiedDomains(ctx, tenantID, appID)), nil
}

// appBrandingPublishAttempts 是发布代次冲突后的重读重试上限。
const appBrandingPublishAttempts = 3

// Publish 把当前草稿提升为已发布覆盖。发布空对象 {} 是合法的撤销语义：
// 应用不再覆盖任何字段，公开端点完全回落租户品牌。
//
// 版本号在写事务外计算，因此事务内核对期望代次：并发发布先行时仓储返回
// ErrVersionConflict，重读草稿与代次后重试，避免两次发布互相覆盖（ADMIN-19）。
func (s *AppBrandingService) Publish(ctx context.Context, tenantID, appID string) (*AppBrandingView, error) {
	if err := s.ensureApp(ctx, tenantID, appID); err != nil {
		return nil, err
	}
	if s.recorder == nil {
		return nil, fmt.Errorf("app branding: recorder is not configured")
	}
	for attempt := 0; attempt < appBrandingPublishAttempts; attempt++ {
		view, err := s.publishOnce(ctx, tenantID, appID)
		if errors.Is(err, repository.ErrVersionConflict) {
			continue
		}
		return view, err
	}
	return nil, response.NewAPIError(response.CodeConflict, "app branding was published concurrently; retry", nil)
}

func (s *AppBrandingService) publishOnce(ctx context.Context, tenantID, appID string) (*AppBrandingView, error) {
	row, err := s.repo.Get(ctx, tenantID, appID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(row.DraftJSON) == "" {
		return nil, response.NewAPIError(response.CodeConflict, "no branding draft to publish", nil)
	}
	overlay, config, err := appbranding.NormalizeOverlay(row.DraftJSON)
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
	if err := s.recorder.Record(ctx, "app_branding.publish", []string{appID}, func(tx context.Context) error {
		return s.repo.Publish(tx, tenantID, appID, config, row.Version, version, now)
	}); err != nil {
		return nil, err
	}
	resolved, err := s.preview(ctx, tenantID, overlay)
	if err != nil {
		return nil, err
	}
	view := viewFromAppRow(row, overlay, resolved, s.verifiedDomains(ctx, tenantID, appID))
	view.PublishedAt = now.Format(time.RFC3339)
	return view, nil
}
