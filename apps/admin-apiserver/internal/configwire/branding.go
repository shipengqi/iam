package configwire

import (
	"encoding/json"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// brandingFields 是品牌草稿的写方向 wire 契约。
// 与全量策略 PUT 相反，这里的字段全部可选：缺省字段沿用已发布配置或默认值，
// 该语义由 tenantbranding.Normalize 拥有，契约只声明允许出现的键和取值规则。
func brandingFields(tenantID string) []Field {
	return []Field{
		{Name: "tenantId", Validate: tenantClaim(tenantID)},
		{Name: "productName", Validate: text(80)},
		{Name: "organizationName", Validate: text(120)},
		{Name: "copyright", Validate: text(200)},
		{Name: "primaryColor", Validate: brandColor},
		{Name: "logoUrl", Validate: brandURL},
		{Name: "faviconUrl", Validate: brandURL},
		{Name: "locale", Validate: localeList},
		{Name: "login", Children: []Field{
			{Name: "showRegister", Validate: boolean},
			{Name: "showForgotPassword", Validate: boolean},
		}},
	}
}

// DecodeBrandingDraft 解码一份品牌草稿：严格白名单、类型/长度/URL/颜色校验，
// 再由 tenantbranding 做逐字段回落与规范化。tenantId 以可信上下文为准。
func DecodeBrandingDraft(tenantID string, raw []byte) (tenantbranding.Config, string, error) {
	fallback := tenantbranding.Default(tenantID)
	var shape map[string]json.RawMessage
	if err := Decode(raw, "branding", brandingFields(tenantID), &shape); err != nil {
		return fallback, "", err
	}
	cfg, normalized, err := tenantbranding.Normalize(tenantID, string(raw))
	if err != nil {
		return fallback, "", response.Invalid("body", "branding config is invalid")
	}
	return cfg, normalized, nil
}

func tenantClaim(expected string) Validator {
	return func(path string, raw json.RawMessage) error {
		if err := text(36)(path, raw); err != nil {
			return err
		}
		var value string
		_ = json.Unmarshal(raw, &value)
		if value != "" && value != expected {
			return response.Invalid(path, "tenantId does not match the authenticated tenant")
		}
		return nil
	}
}

func brandColor(path string, raw json.RawMessage) error {
	if err := text(16)(path, raw); err != nil {
		return err
	}
	var value string
	_ = json.Unmarshal(raw, &value)
	if value != "" && !tenantbranding.ValidPrimaryColor(value) {
		return response.Invalid(path, "must be a #RRGGBB value")
	}
	return nil
}

func brandURL(path string, raw json.RawMessage) error {
	if err := text(2048)(path, raw); err != nil {
		return err
	}
	var value string
	_ = json.Unmarshal(raw, &value)
	if value != "" && !strings.HasPrefix(value, "https://") &&
		!(strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//")) {
		return response.Invalid(path, "must be an https or same-origin path")
	}
	return nil
}

func localeList(path string, raw json.RawMessage) error {
	if err := textList(10, 0)(path, raw); err != nil {
		return err
	}
	var values []string
	_ = json.Unmarshal(raw, &values)
	for _, tag := range values {
		if strings.TrimSpace(tag) == "" {
			return response.Invalid(path, "locale tags must be non-empty")
		}
	}
	return nil
}
