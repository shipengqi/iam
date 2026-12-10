// Package tenantbranding 拥有「已发布品牌」的全部事实：wire 形状、默认值、
// 逐字段回落、颜色规则与读取语义。草稿只属于管理端写入路径，公开端点与
// 邮件渲染只能拿到本 module 投影出的已发布品牌。
package tenantbranding

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/iam-platform/iam/packages/go/platform/mail"
)

// 标语的语言数量与长度上限只有一份声明：管理端写入契约与应用覆盖层共用，
// 避免两端各自维护数字后产生形状分叉。
const (
	MaxCopyLocales  = 10
	MaxHeadlineRune = 60
	MaxDescRune     = 120
)

// localeTagPattern 只接受 BCP 47 的形状（zh-CN / en / pt-BR），挡住任意字符串当键。
var localeTagPattern = regexp.MustCompile(`^[A-Za-z]{2,3}(-[A-Za-z0-9]{2,8})*$`)

// ValidLocaleTag 是登录页标语语言标签的唯一形状判定。
func ValidLocaleTag(tag string) bool { return localeTagPattern.MatchString(tag) }

// LoginCopy 是登录页品牌标语：按 locale 分别配置。
// 这里不补默认值——空字段由展示层回落内置文案，避免文案出现两份真相。
type LoginCopy struct {
	Headline string `json:"headline,omitempty"`
	Desc     string `json:"desc,omitempty"`
}

// LoginFlags 是登录页展示配置；指针布尔确保显式的 false 不会被 omitempty 吞掉。
type LoginFlags struct {
	ShowRegister       *bool                `json:"showRegister,omitempty"`
	ShowForgotPassword *bool                `json:"showForgotPassword,omitempty"`
	Copy               map[string]LoginCopy `json:"copy,omitempty"`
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
	fallback.Locale = normalizeLocales(stored.Locale)
	fallback.Login = normalizeLogin(stored.Login)
	normalized, err := marshal(fallback)
	return fallback, normalized, err
}

// normalizeLocales 让存储层的语言列表保持稳定：去空白、去空项、去重保序。
// 形状校验属于写入契约（configwire），这里只做不会失败的整理；顺序不能变，
// 因为首项是登录页初始语言与系统邮件语言的兜底。
func normalizeLocales(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		tag := strings.TrimSpace(raw)
		if tag == "" {
			continue
		}
		key := strings.ToLower(tag)
		if _, duplicate := seen[key]; duplicate {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, tag)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// normalizeLogin 让「未配置」在 wire 上只有一种表示：空语言键、空标语与空表
// 一律省略，展示层据此逐字段回落内置文案。
func normalizeLogin(login *LoginFlags) *LoginFlags {
	if login == nil {
		return nil
	}
	normalized := &LoginFlags{ShowRegister: login.ShowRegister, ShowForgotPassword: login.ShowForgotPassword}
	for tag, copy := range login.Copy {
		tag = strings.TrimSpace(tag)
		copy.Headline = strings.TrimSpace(copy.Headline)
		copy.Desc = strings.TrimSpace(copy.Desc)
		if tag == "" || (copy.Headline == "" && copy.Desc == "") {
			continue
		}
		if normalized.Copy == nil {
			normalized.Copy = make(map[string]LoginCopy, len(login.Copy))
		}
		normalized.Copy[tag] = copy
	}
	if normalized.Copy == nil && normalized.ShowRegister == nil && normalized.ShowForgotPassword == nil {
		return nil
	}
	return normalized
}

func marshal(cfg Config) (string, error) {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("tenantbranding: marshal config: %w", err)
	}
	return string(raw), nil
}
