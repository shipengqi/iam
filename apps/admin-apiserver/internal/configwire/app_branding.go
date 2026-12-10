package configwire

import (
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/domainverify"
	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// appBrandingFields 是应用品牌覆盖的写方向 wire 契约：只有外观字段。
// 租户事实与登录策略入口不在此列，出现即 400，绝不静默丢弃。
func appBrandingFields() []Field {
	return []Field{
		{Name: "productName", Validate: text(80)},
		{Name: "logoUrl", Validate: appBrandURL},
		{Name: "faviconUrl", Validate: appBrandURL},
		{Name: "primaryColor", Validate: brandColor},
		{Name: "login", Children: []Field{
			{Name: "copy", Validate: copyMap(maxCopyLocales)},
		}},
	}
}

// DecodeAppBrandingDraft 严格解码应用品牌覆盖：非白名单键报明确错误，
// 其他类型/长度/颜色规则复用租户品牌契约，规范化由 appbranding 拥有。
func DecodeAppBrandingDraft(raw []byte) (appbranding.Overlay, string, error) {
	var shape map[string]json.RawMessage
	if err := Decode(raw, "app branding", appBrandingFields(), &shape); err != nil {
		var apiErr *response.APIError
		if errors.As(err, &apiErr) {
			if details, ok := apiErr.Details.(map[string]string); ok &&
				strings.HasPrefix(details["reason"], "unknown ") {
				return appbranding.Overlay{}, "", response.Invalid(
					details["field"], "应用品牌不能覆盖该字段")
			}
		}
		return appbranding.Overlay{}, "", err
	}
	overlay, normalized, err := appbranding.NormalizeOverlay(string(raw))
	if err != nil {
		return appbranding.Overlay{}, "", response.Invalid("body", err.Error())
	}
	return overlay, normalized, nil
}

// appBrandURL 收紧应用 Logo/Favicon：同源路径或 https 公网主机名，
// 禁 IP 直连、端口、userinfo、本机/云元数据主机与 data:。
// 主机名判定复用 domainverify.ValidDomain，不另立一套规则。
func appBrandURL(path string, raw json.RawMessage) error {
	if err := text(2048)(path, raw); err != nil {
		return err
	}
	var value string
	_ = json.Unmarshal(raw, &value)
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") {
		return nil
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil ||
		parsed.Port() != "" || !domainverify.ValidDomain(parsed.Host) {
		return response.Invalid(path, "must be an https public host or a same-origin path")
	}
	host := parsed.Host
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata.google.internal" || host == "metadata" ||
		strings.HasSuffix(host, ".metadata") {
		return response.Invalid(path, "host is not a public address")
	}
	return nil
}
