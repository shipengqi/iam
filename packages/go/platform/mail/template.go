package mail

import (
	"bytes"
	"fmt"
	"html/template"
	"regexp"
	"strconv"
	"strings"
)

// Kind 是邮件的领域标识，与通知 Notification.Template 共用同一字符串；
// 它不是 SMTP adapter 的模板名，渲染完全独立于发送器。
type Kind string

const (
	KindPasswordReset   Kind = "password_reset"
	KindEmailVerify     Kind = "email_verify"
	KindPasswordChanged Kind = "password_changed"
)

// Brand 是渲染邮件需要的已发布品牌事实。草稿品牌不得传入。
// JSON 标签让 tenantbranding.Config 可以内嵌本类型，共用同一份 wire 声明。
type Brand struct {
	ProductName      string `json:"productName"`
	OrganizationName string `json:"organizationName"`
	PrimaryColor     string `json:"primaryColor"`
	Copyright        string `json:"copyright"`
}

// DefaultBrand 是四个品牌字面量的唯一声明；公开端点、邮件与管理端都经
// platform/tenantbranding 从这里派生默认值，用于尚无已发布配置的租户。
func DefaultBrand() Brand {
	return Brand{
		ProductName:      "Workforce ID",
		OrganizationName: "IAM",
		Copyright:        "© 2026 IAM",
		PrimaryColor:     "#FFE3D6",
	}
}

// RenderSpec 是渲染器的唯一输入。Values 只允许领域变量 link/minutes，
// 不接受任意 HTML，正文模板固定持有。
type RenderSpec struct {
	Kind     Kind
	Language string
	Brand    Brand
	Values   map[string]string
}

// Renderer 把模板标识、语言、品牌与变量渲染成邮件主题和正文。
// 生产者不依赖 SMTP adapter，可在单测中直接验证。
type Renderer interface {
	Render(RenderSpec) (subject, body string, err error)
}

var brandColorRe = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// ValidBrandColor 是品牌色的唯一规则：只接受 #RRGGBB。
// tenantbranding 在读取与写入校验时都复用这里的判定。
func ValidBrandColor(value string) bool { return brandColorRe.MatchString(value) }

// Normalized 把不合法的品牌色回落为默认色；其余字段保持原样。
func (b Brand) Normalized() Brand {
	if !ValidBrandColor(b.PrimaryColor) {
		b.PrimaryColor = DefaultBrand().PrimaryColor
	}
	return b
}

// NormalizeLanguage 把用户/租户语言归一到受支持语种；未知值返回空串，
// 由调用方按「用户偏好 → 租户已发布语言 → 默认语言」选择。
func NormalizeLanguage(raw string) string {
	s := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "_", "-")
	switch {
	case strings.HasPrefix(s, "zh"):
		return "zh"
	case strings.HasPrefix(s, "en"):
		return "en"
	default:
		return ""
	}
}

type mailText struct {
	Subject string
	Title   string
	Intro   string
	Action  string
	Footer  string
}

var texts = map[Kind]map[string]mailText{
	KindPasswordReset: {
		"zh": {"重置你的密码", "重置你的密码", "我们收到了针对该账号的密码重置请求。请在", "重置密码", "如果你没有发起此请求，请忽略这封邮件，你的密码不会被修改。"},
		"en": {"Reset your password", "Reset your password", "We received a password reset request for your account. Please use this link within", "Reset password", "If you did not request this, ignore this email; your password will not change."},
	},
	KindEmailVerify: {
		"zh": {"验证你的邮箱", "验证你的邮箱", "请点击下面的链接完成邮箱验证，链接将在", "验证邮箱", "如果你没有注册此账号，请忽略这封邮件。"},
		"en": {"Verify your email", "Verify your email", "Use the link below to verify your email address. It expires in", "Verify email", "If you did not create this account, you can ignore this email."},
	},
	KindPasswordChanged: {
		"zh": {"你的密码已变更", "你的密码已变更", "你的账号密码刚刚更新，此前签发的所有登录会话已失效。", "", "如果不是你本人操作，请立即联系管理员。"},
		"en": {"Your password was changed", "Your password was changed", "Your password was just updated and all previously issued sign-in sessions were revoked", "", "If this was not you, contact your administrator immediately."},
	},
}

const shellTemplate = `<div style="font-family:-apple-system,Segoe UI,sans-serif;max-width:520px;margin:auto;padding:24px;color:#1d1d1f">
<div style="height:4px;border-radius:2px;background:{{.PrimaryColor}}"></div>
<h2>{{.Title}}</h2>
<p>{{.Intro}}{{if .Expires}} {{.Expires}}{{end}}{{if eq .Lang "zh"}}。{{else}}.{{end}}</p>
{{if .Link}}<p><a href="{{.Link}}" style="color:#0071e3">{{.Action}}</a></p>{{end}}
<p style="color:#86868b;font-size:13px">{{.Footer}}</p>
<hr style="border:none;border-top:1px solid #e5e5e7;margin:20px 0">
<p style="color:#86868b;font-size:12px">{{.OrganizationName}} · {{.ProductName}} · {{.Copyright}}</p>
</div>`

type shellData struct {
	Lang             string
	PrimaryColor     string
	Title            string
	Intro            string
	Expires          string
	Link             string
	Action           string
	Footer           string
	OrganizationName string
	ProductName      string
	Copyright        string
}

// TemplateRenderer 持有固定模板资源，不持有任何租户状态；并发调用安全。
type TemplateRenderer struct {
	tmpl *template.Template
}

func NewTemplateRenderer() *TemplateRenderer {
	return &TemplateRenderer{tmpl: template.Must(template.New("mail").Parse(shellTemplate))}
}

func (r *TemplateRenderer) Render(spec RenderSpec) (string, string, error) {
	locales := texts[spec.Kind]
	if locales == nil {
		return "", "", fmt.Errorf("mail: unsupported kind %q", spec.Kind)
	}
	lang := NormalizeLanguage(spec.Language)
	if lang == "" {
		lang = "zh"
	}
	text, ok := locales[lang]
	if !ok {
		return "", "", fmt.Errorf("mail: unsupported language %q", spec.Language)
	}
	expires, err := expiry(spec.Kind, lang, spec.Values["minutes"])
	if err != nil {
		return "", "", err
	}
	brand := spec.Brand.Normalized()
	data := shellData{
		Lang: lang, PrimaryColor: brand.PrimaryColor, Title: text.Title, Intro: text.Intro,
		Expires: expires, Link: spec.Values["link"], Action: text.Action, Footer: text.Footer,
		OrganizationName: brand.OrganizationName, ProductName: brand.ProductName, Copyright: brand.Copyright,
	}
	var buf bytes.Buffer
	if err := r.tmpl.Execute(&buf, data); err != nil {
		return "", "", err
	}
	return text.Subject, buf.String(), nil
}

func expiry(kind Kind, lang, minutesRaw string) (string, error) {
	if kind == KindPasswordChanged {
		return "", nil
	}
	minutes, err := strconv.Atoi(minutesRaw)
	if err != nil || minutes <= 0 {
		return "", fmt.Errorf("mail: invalid expiry minutes %q", minutesRaw)
	}
	if kind == KindEmailVerify {
		hours := minutes / 60
		if hours < 1 {
			hours = 1
		}
		if lang == "zh" {
			return fmt.Sprintf("%d 小时", hours), nil
		}
		return fmt.Sprintf("%d hour(s)", hours), nil
	}
	if lang == "zh" {
		return fmt.Sprintf("%d 分钟", minutes), nil
	}
	return fmt.Sprintf("%d minute(s)", minutes), nil
}

var _ Renderer = (*TemplateRenderer)(nil)
