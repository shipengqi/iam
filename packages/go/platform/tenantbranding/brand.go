// Package tenantbranding 拥有「已发布品牌」的全部事实：wire 形状、默认值、
// 逐字段回落、颜色规则与读取语义。草稿只属于管理端写入路径，公开端点与
// 邮件渲染只能拿到本 module 投影出的已发布品牌。
package tenantbranding

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/mail"
)

// LoginFlags 是登录页开关；指针布尔确保显式的 false 不会被 omitempty 吞掉。
type LoginFlags struct {
	ShowRegister       *bool `json:"showRegister,omitempty"`
	ShowForgotPassword *bool `json:"showForgotPassword,omitempty"`
}

// Config 是品牌 wire 形状的唯一声明，管理端草稿、已发布列与公开端点共用。
// mail.Brand 内嵌于此，因此邮件渲染拿到的也是同一份已发布事实。
type Config struct {
	mail.Brand
	TenantID   string      `json:"tenantId"`
	LogoURL    string      `json:"logoUrl,omitempty"`
	FaviconURL string      `json:"faviconUrl,omitempty"`
	Locale     []string    `json:"locale,omitempty"`
	Login      *LoginFlags `json:"login,omitempty"`
}

// View 附管理端版本元数据；公开端点只输出 Config，不含草稿版本。
type View struct {
	Config
	DraftVersion int    `json:"draftVersion"`
	PublishedAt  string `json:"publishedAt"`
}

// Default 是缺省已发布品牌。四个文字/颜色字面量只有 mail.DefaultBrand 一份；
// 这里只补租户标识，任何调用方都不再自带默认值。
func Default(tenantID string) Config {
	return Config{TenantID: tenantID, Brand: mail.DefaultBrand()}
}

// ValidPrimaryColor 复用 platform/mail 的颜色规则：只接受 #RRGGBB。
func ValidPrimaryColor(value string) bool { return mail.ValidBrandColor(value) }

// Normalize 把一份持久化或请求中的品牌 JSON 投影为受控 Config。
// 未知字段与错误类型被拒绝；空字段回落默认；非法颜色回落默认色。
// 返回的 normalized 只含白名单字段，供持久化与公开端点共用。
func Normalize(tenantID string, raw string) (Config, string, error) {
	fallback := Default(tenantID)
	if strings.TrimSpace(raw) == "" {
		normalized, err := marshal(fallback)
		return fallback, normalized, err
	}
	var stored Config
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&stored); err != nil {
		return fallback, "", fmt.Errorf("tenantbranding: decode config: %w", err)
	}
	stored.TenantID = tenantID
	if stored.ProductName != "" {
		fallback.ProductName = stored.ProductName
	}
	if stored.OrganizationName != "" {
		fallback.OrganizationName = stored.OrganizationName
	}
	if stored.Copyright != "" {
		fallback.Copyright = stored.Copyright
	}
	if ValidPrimaryColor(stored.PrimaryColor) {
		fallback.PrimaryColor = stored.PrimaryColor
	}
	fallback.LogoURL = stored.LogoURL
	fallback.FaviconURL = stored.FaviconURL
	fallback.Locale = stored.Locale
	fallback.Login = stored.Login
	normalized, err := marshal(fallback)
	return fallback, normalized, err
}

func marshal(cfg Config) (string, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("tenantbranding: marshal config: %w", err)
	}
	return string(raw), nil
}
