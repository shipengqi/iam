package service

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// BrandingService 是品牌草稿/发布的唯一规则点：wire 校验、默认值补齐、版本推进
// 和审计事实都藏在实现里。调用方只需给出可信租户与原始 JSON，不需要知道表结构、
// 草稿与已发布列的区分，也不需要自己拼装审计事件。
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

// BrandingLogin 使用指针布尔，确保显式的 false 不会被 omitempty 吞掉。
type BrandingLogin struct {
	ShowRegister       *bool  `json:"showRegister,omitempty"`
	ShowForgotPassword *bool  `json:"showForgotPassword,omitempty"`
	Captcha            string `json:"captcha,omitempty"`
}

// brandingConfig 是持久化与公开视图共用的 wire 形状，不含管理端元数据。
type brandingConfig struct {
	TenantID         string         `json:"tenantId"`
	ProductName      string         `json:"productName"`
	OrganizationName string         `json:"organizationName"`
	LogoURL          string         `json:"logoUrl,omitempty"`
	FaviconURL       string         `json:"faviconUrl,omitempty"`
	Copyright        string         `json:"copyright"`
	PrimaryColor     string         `json:"primaryColor"`
	Locale           []string       `json:"locale,omitempty"`
	Login            *BrandingLogin `json:"login,omitempty"`
}

// BrandingView 与 packages/ui 的 Branding wire 形状对齐，另附管理端版本元数据。
type BrandingView struct {
	brandingConfig
	DraftVersion int    `json:"draftVersion"`
	PublishedAt  string `json:"publishedAt"`
}

func (v BrandingView) config() brandingConfig { return v.brandingConfig }
func (c brandingConfig) view() BrandingView  { return BrandingView{brandingConfig: c} }

// 默认值与 auth-service 的 public branding 兜底保持一致，管理端首屏不会
// 出现与登录页不同的品牌文案。
func defaultBrandingView(tenantID string) BrandingView {
	return BrandingView{brandingConfig: brandingConfig{
		TenantID:         tenantID,
		ProductName:      "Workforce ID",
		OrganizationName: "IAM",
		Copyright:        "© 2026 IAM",
		PrimaryColor:     "#FFE3D6",
	}}
}

var (
	brandColorRe = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
	brandFields  = map[string]bool{
		"tenantId": true, "productName": true, "organizationName": true,
		"logoUrl": true, "faviconUrl": true, "copyright": true,
		"primaryColor": true, "locale": true, "login": true,
	}
	brandLoginFields = map[string]bool{
		"showRegister": true, "showForgotPassword": true, "captcha": true,
	}
)

func brandingError(message string) error {
	return response.NewAPIError(response.CodeValidation, message, nil)
}

// decodeBranding 把任意 JSON 投影为受控 wire：未知字段拒绝、类型与长度校验、
// URL scheme 白名单；tenantId 以可信上下文为准，不接受请求体改租户。
func decodeBranding(tenantID string, raw []byte) (BrandingView, string, error) {
	view := defaultBrandingView(tenantID)
	var fields map[string]json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &fields) != nil || fields == nil {
		return view, "", brandingError("branding config must be a JSON object")
	}
	for key := range fields {
		if !brandFields[key] {
			return view, "", brandingError("unknown branding field: " + key)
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
	productName, err := text("productName", 80)
	if err != nil {
		return view, "", err
	}
	organizationName, err := text("organizationName", 120)
	if err != nil {
		return view, "", err
	}
	copyright, err := text("copyright", 200)
	if err != nil {
		return view, "", err
	}
	primaryColor, err := text("primaryColor", 16)
	if err != nil {
		return view, "", err
	}
	logoURL, err := text("logoUrl", 2048)
	if err != nil {
		return view, "", err
	}
	faviconURL, err := text("faviconUrl", 2048)
	if err != nil {
		return view, "", err
	}
	tenantClaim, err := text("tenantId", 36)
	if err != nil {
		return view, "", err
	}
	if tenantClaim != "" && tenantClaim != tenantID {
		return view, "", brandingError("tenantId does not match the authenticated tenant")
	}
	if productName != "" {
		view.ProductName = productName
	}
	if organizationName != "" {
		view.OrganizationName = organizationName
	}
	if copyright != "" {
		view.Copyright = copyright
	}
	if primaryColor != "" {
		if !brandColorRe.MatchString(primaryColor) {
			return view, "", brandingError("primaryColor must be a #RRGGBB value")
		}
		view.PrimaryColor = primaryColor
	}
	for name, url := range map[string]string{"logoUrl": logoURL, "faviconUrl": faviconURL} {
		if url != "" && !brandSafeURL(url) {
			return view, "", brandingError(name + " must be an https or same-origin path")
		}
	}
	view.LogoURL, view.FaviconURL = logoURL, faviconURL

	if rawLocale, ok := fields["locale"]; ok {
		var locale []string
		if err := json.Unmarshal(rawLocale, &locale); err != nil || len(locale) > 10 {
			return view, "", brandingError("locale must be an array of at most 10 tags")
		}
		for _, tag := range locale {
			if tag == "" {
				return view, "", brandingError("locale tags must be non-empty")
			}
		}
		view.Locale = locale
	}
	if rawLogin, ok := fields["login"]; ok {
		var loginFields map[string]json.RawMessage
		if err := json.Unmarshal(rawLogin, &loginFields); err != nil || loginFields == nil {
			return view, "", brandingError("login must be an object")
		}
		for key := range loginFields {
			if !brandLoginFields[key] {
				return view, "", brandingError("unknown login field: " + key)
			}
		}
		login := &BrandingLogin{}
		for _, key := range []string{"showRegister", "showForgotPassword"} {
			value, ok := loginFields[key]
			if !ok {
				continue
			}
			var flag bool
			if err := json.Unmarshal(value, &flag); err != nil {
				return view, "", brandingError("login." + key + " must be a boolean")
			}
			if key == "showRegister" {
				login.ShowRegister = &flag
			} else {
				login.ShowForgotPassword = &flag
			}
		}
		if value, ok := loginFields["captcha"]; ok {
			if err := json.Unmarshal(value, &login.Captcha); err != nil {
				return view, "", brandingError("login.captcha must be a string")
			}
		}
		view.Login = login
	}

	normalized, err := json.Marshal(view.config())
	if err != nil {
		return view, "", fmt.Errorf("branding: marshal config: %w", err)
	}
	return view, string(normalized), nil
}

func brandSafeURL(value string) bool {
	if strings.HasPrefix(value, "https://") {
		return true
	}
	return strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//")
}

func viewFromRow(tenantID, config string, draftVersion int, publishedAt *time.Time) (BrandingView, string, error) {
	view := defaultBrandingView(tenantID)
	if strings.TrimSpace(config) != "" {
		var stored brandingConfig
		if err := json.Unmarshal([]byte(config), &stored); err == nil {
			stored.TenantID = tenantID
			if stored.ProductName == "" {
				stored.ProductName = view.ProductName
			}
			if stored.OrganizationName == "" {
				stored.OrganizationName = view.OrganizationName
			}
			if stored.Copyright == "" {
				stored.Copyright = view.Copyright
			}
			if stored.PrimaryColor == "" {
				stored.PrimaryColor = view.PrimaryColor
			}
			view = stored.view()
		}
	}
	view.DraftVersion = draftVersion
	if publishedAt != nil {
		view.PublishedAt = publishedAt.UTC().Format(time.RFC3339)
	}
	normalized, err := json.Marshal(view.config())
	return view, string(normalized), err
}

// Get 返回管理端草稿视图：优先草稿，草稿为空时回落到已发布配置，都没有则用默认值。
func (s *BrandingService) Get(ctx context.Context, tenantID string) (*BrandingView, error) {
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
func (s *BrandingService) SaveDraft(ctx context.Context, tenantID string, raw []byte) (*BrandingView, error) {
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
func (s *BrandingService) Publish(ctx context.Context, tenantID string) (*BrandingView, error) {
	row, err := s.repo.Get(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	view, config, err := viewFromRow(tenantID, row.DraftJSON, row.DraftVersion, row.PublishedAt)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(row.DraftJSON) == "" || strings.TrimSpace(config) == "" {
		return nil, response.NewAPIError(response.CodeConflict, "no branding draft to publish", nil)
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
