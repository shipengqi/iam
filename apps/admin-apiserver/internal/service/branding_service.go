package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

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

var (
	brandFields = map[string]bool{
		"tenantId": true, "productName": true, "organizationName": true,
		"logoUrl": true, "faviconUrl": true, "copyright": true,
		"primaryColor": true, "locale": true, "login": true,
	}
	brandLoginFields = map[string]bool{
		"showRegister": true, "showForgotPassword": true,
	}
)

func brandingError(message string) error {
	return response.NewAPIError(response.CodeValidation, message, nil)
}

// decodeBranding 校验写方向的原始 JSON：未知字段拒绝、类型与长度校验、
// URL scheme 白名单；tenantId 以可信上下文为准，不接受请求体改租户。
// 归一化与默认值补齐交给 tenantbranding.Normalize，与公开读取共用同一份规则。
func decodeBranding(tenantID string, raw []byte) (tenantbranding.View, string, error) {
	fallback := tenantbranding.View{Config: tenantbranding.Default(tenantID)}
	var fields map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &fields) != nil || fields == nil {
		return fallback, "", brandingError("branding config must be a JSON object")
	}
	for key := range fields {
		if !brandFields[key] {
			return fallback, "", brandingError("unknown branding field: " + key)
		}
	}
	text := func(key string, max int) (string, error) {
		value, ok := fields[key]
		if !ok {
			return "", nil
		}
		var out string
		if err := json.Unmarshal(value, &out); err != nil {
			return "", brandingError(key + " must be a string")
		}
		if len([]rune(out)) > max {
			return "", brandingError(key + " is too long")
		}
		return out, nil
	}
	for _, field := range []struct {
		name string
		max  int
	}{{"productName", 80}, {"organizationName", 120}, {"copyright", 200}} {
		if _, err := text(field.name, field.max); err != nil {
			return fallback, "", err
		}
	}
	primaryColor, err := text("primaryColor", 16)
	if err != nil {
		return fallback, "", err
	}
	logoURL, err := text("logoUrl", 2048)
	if err != nil {
		return fallback, "", err
	}
	faviconURL, err := text("faviconUrl", 2048)
	if err != nil {
		return fallback, "", err
	}
	tenantClaim, err := text("tenantId", 36)
	if err != nil {
		return fallback, "", err
	}
	if tenantClaim != "" && tenantClaim != tenantID {
		return fallback, "", brandingError("tenantId does not match the authenticated tenant")
	}
	if primaryColor != "" && !tenantbranding.ValidPrimaryColor(primaryColor) {
		return fallback, "", brandingError("primaryColor must be a #RRGGBB value")
	}
	for name, url := range map[string]string{"logoUrl": logoURL, "faviconUrl": faviconURL} {
		if url != "" && !brandSafeURL(url) {
			return fallback, "", brandingError(name + " must be an https or same-origin path")
		}
	}
	if rawLocale, ok := fields["locale"]; ok {
		var locale []string
		if err := json.Unmarshal(rawLocale, &locale); err != nil || len(locale) > 10 {
			return fallback, "", brandingError("locale must be an array of at most 10 tags")
		}
		for _, tag := range locale {
			if tag == "" {
				return fallback, "", brandingError("locale tags must be non-empty")
			}
		}
	}
	if rawLogin, ok := fields["login"]; ok {
		var loginFields map[string]json.RawMessage
		if err := json.Unmarshal(rawLogin, &loginFields); err != nil || loginFields == nil {
			return fallback, "", brandingError("login must be an object")
		}
		for key := range loginFields {
			if !brandLoginFields[key] {
				return fallback, "", brandingError("unknown login field: " + key)
			}
		}
		for _, key := range []string{"showRegister", "showForgotPassword"} {
			if _, ok := loginFields[key]; !ok {
				continue
			}
			var flag bool
			if err := json.Unmarshal(loginFields[key], &flag); err != nil {
				return fallback, "", brandingError("login." + key + " must be a boolean")
			}
		}
	}

	cfg, normalized, err := tenantbranding.Normalize(tenantID, string(raw))
	if err != nil {
		return fallback, "", brandingError("branding config is invalid")
	}
	return tenantbranding.View{Config: cfg}, normalized, nil
}

func brandSafeURL(value string) bool {
	if strings.HasPrefix(value, "https://") {
		return true
	}
	return strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//")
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
	view, normalized, err := decodeBranding(tenantID, raw)
	if err != nil {
		return nil, err
	}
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

// Publish 把当前草稿提升为已发布版本。首次发布保留 version=1，此后每次 +1；
// 草稿版本不重置，保留编辑历史。品牌不改变授权，故不递增 policy_version。
func (s *BrandingService) Publish(ctx context.Context, tenantID string) (*tenantbranding.View, error) {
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
	if s.recorder == nil {
		return nil, fmt.Errorf("branding: recorder is not configured")
	}
	err = s.recorder.Record(ctx, "branding.publish", []string{tenantID}, func(tx context.Context) error {
		return s.repo.Publish(tx, tenantID, config, version, now)
	})
	if err != nil {
		return nil, err
	}
	view.PublishedAt = now.Format(time.RFC3339)
	return &view, nil
}
