// Package appbranding 拥有应用级品牌覆盖的唯一事实：可覆盖字段白名单、
// 写入规范化与「是否已发布」的读取语义。
//
// 这里只存稀疏 overlay，不存完整品牌配置；未覆盖字段的回落由 brandresolve
// 在服务端逐字段计算。空串与缺省一律视为未设置，写方向非法值直接拒绝。
package appbranding

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

// Overlay 是应用可覆盖字段的唯一声明；零值 = 全部回落租户。
// 租户事实（organizationName/copyright/locale/tenantId）与认证策略入口
// （login.showRegister/showForgotPassword）不在白名单内，解码时会被拒绝。
type Overlay struct {
	ProductName  string            `json:"productName,omitempty"`
	LogoURL      string            `json:"logoUrl,omitempty"`
	FaviconURL   string            `json:"faviconUrl,omitempty"`
	PrimaryColor string            `json:"primaryColor,omitempty"`
	Login        *LoginCopyOverlay `json:"login,omitempty"`
}

// LoginCopyOverlay 只允许 copy；showRegister / showForgotPassword 属租户策略入口。
type LoginCopyOverlay struct {
	Copy map[string]tenantbranding.LoginCopy `json:"copy,omitempty"`
}

// NormalizeOverlay 严格解码一份 overlay：未知字段与非法值报错，空串字段丢弃，
// 并返回可直接持久化的规范化 JSON。颜色在这里校验；读方向遇到非法颜色由
// brandresolve 回落到租户值，两向语义各自收口。
func NormalizeOverlay(raw string) (Overlay, string, error) {
	empty := Overlay{}
	if strings.TrimSpace(raw) == "" {
		return empty, "{}", nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var overlay Overlay
	if err := dec.Decode(&overlay); err != nil {
		return empty, "", fmt.Errorf("appbranding: decode overlay: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return empty, "", err
	}

	overlay.ProductName = strings.TrimSpace(overlay.ProductName)
	overlay.LogoURL = strings.TrimSpace(overlay.LogoURL)
	overlay.FaviconURL = strings.TrimSpace(overlay.FaviconURL)
	overlay.PrimaryColor = strings.TrimSpace(overlay.PrimaryColor)
	if overlay.PrimaryColor != "" && !tenantbranding.ValidPrimaryColor(overlay.PrimaryColor) {
		return empty, "", fmt.Errorf("appbranding: primaryColor must be #RRGGBB")
	}

	if overlay.Login != nil {
		normalizedCopy, err := normalizeCopy(overlay.Login.Copy)
		if err != nil {
			return empty, "", err
		}
		if len(normalizedCopy) == 0 {
			overlay.Login = nil
		} else {
			overlay.Login = &LoginCopyOverlay{Copy: normalizedCopy}
		}
	}

	normalized, err := json.Marshal(overlay)
	if err != nil {
		return empty, "", fmt.Errorf("appbranding: marshal overlay: %w", err)
	}
	return overlay, string(normalized), nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return fmt.Errorf("appbranding: overlay must be a single JSON object")
		}
		return fmt.Errorf("appbranding: invalid trailing JSON: %w", err)
	}
	return nil
}

// normalizeCopy 复用 tenantbranding 的语言标签与长度约束；空键、空字段与
// 空表都被丢弃，让「未覆盖」只有一种表示。
func normalizeCopy(in map[string]tenantbranding.LoginCopy) (map[string]tenantbranding.LoginCopy, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > tenantbranding.MaxCopyLocales {
		return nil, fmt.Errorf("appbranding: login.copy has too many locales")
	}
	out := make(map[string]tenantbranding.LoginCopy, len(in))
	for rawTag, entry := range in {
		tag := strings.TrimSpace(rawTag)
		if !tenantbranding.ValidLocaleTag(tag) {
			return nil, fmt.Errorf("appbranding: login.copy key %q is not a locale tag", rawTag)
		}
		entry.Headline = strings.TrimSpace(entry.Headline)
		entry.Desc = strings.TrimSpace(entry.Desc)
		if len([]rune(entry.Headline)) > tenantbranding.MaxHeadlineRune {
			return nil, fmt.Errorf("appbranding: login.copy.%s.headline is too long", tag)
		}
		if len([]rune(entry.Desc)) > tenantbranding.MaxDescRune {
			return nil, fmt.Errorf("appbranding: login.copy.%s.desc is too long", tag)
		}
		if entry.Headline == "" && entry.Desc == "" {
			continue
		}
		out[tag] = entry
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}
