package configwire

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/netguard"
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
// 禁 IP 直连、端口、userinfo、本机/内网/云元数据主机与 data:。
// 主机名与保留后缀判定统一委托给 platform/netguard.ValidateURL。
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
	if _, err := netguard.ValidateURL(context.Background(), value, netguard.URLPolicy{
		Schemes:   []string{"https"},
		AllowIP:   false,
		AllowPort: false,
	}); err != nil {
		if errors.Is(err, netguard.ErrHostNotPublic) || errors.Is(err, netguard.ErrTargetBlocked) {
			return response.Invalid(path, "host is not a public address")
		}
		return response.Invalid(path, "must be an https public host or a same-origin path")
	}
	return nil
}
