package configwire

import (
	"encoding/json"
	"regexp"
	"strconv"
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
			{Name: "copy", Validate: copyMap(maxCopyLocales)},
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

// localeList 校验有序语言列表：首项是主语言，因此除形状外还要拒绝重复项，
// 否则同一语言出现两次会让「首个可用项」的读法失去意义。
func localeList(path string, raw json.RawMessage) error {
	if err := textList(10, 0)(path, raw); err != nil {
		return err
	}
	var values []string
	_ = json.Unmarshal(raw, &values)
	seen := make(map[string]struct{}, len(values))
	for _, rawTag := range values {
		tag := strings.TrimSpace(rawTag)
		if tag == "" {
			return response.Invalid(path, "locale tags must be non-empty")
		}
		if !localeTagPattern.MatchString(tag) {
			return response.Invalid(path, "must be a locale tag such as zh-CN")
		}
		key := strings.ToLower(tag)
		if _, duplicate := seen[key]; duplicate {
			return response.Invalid(path, "locale tags must be unique")
		}
		seen[key] = struct{}{}
	}
	return nil
}

// 标语的长度上限与前端表单的 maxlength 保持一致，避免两端各有一套数字。
const (
	maxCopyLocales  = 10
	maxHeadlineRune = 60
	maxDescRune     = 120
)

// localeTagPattern 只接受 BCP 47 的形状（zh-CN / en / pt-BR），挡住任意字符串当键。
var localeTagPattern = regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$`)

// copyMap 校验按 locale 分组的标语：键是语言标签，值是只含 headline/desc 的对象。
// 动态键无法用 Children 表达，因此整张表在这里一次校验完，路径精确到具体语言。
func copyMap(maxLocales int) Validator {
	return func(path string, raw json.RawMessage) error {
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
			return response.Invalid(path, "must be an object keyed by locale")
		}
		if len(entries) > maxLocales {
			return response.Invalid(path, "must have at most "+strconv.Itoa(maxLocales)+" locales")
		}
		for tag, value := range entries {
			entry := path + "." + tag
			if !localeTagPattern.MatchString(tag) {
				return response.Invalid(entry, "must be a locale tag such as zh-CN")
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(value, &fields); err != nil || fields == nil {
				return response.Invalid(entry, "must be a JSON object")
			}
			for name, field := range fields {
				switch name {
				case "headline":
					if err := text(maxHeadlineRune)(entry+"."+name, field); err != nil {
						return err
					}
				case "desc":
					if err := text(maxDescRune)(entry+"."+name, field); err != nil {
						return err
					}
				default:
					return response.Invalid(entry+"."+name, "unknown branding field")
				}
			}
		}
		return nil
	}
}
