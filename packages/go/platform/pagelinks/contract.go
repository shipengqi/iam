// Package pagelinks 是托管页面链接的唯一拼装与校验契约。
// auth-service 发出的验证/重置链接与 console 的登录页预览共用同一组规则，
// 避免后端猜域名、前端另写一套校验而产生漂移。
package pagelinks

import (
	"net"
	"net/url"
	"strings"
)

// ErrorCode 是稳定的契约错误码，前后端测试共用。
type ErrorCode string

const (
	BaseMissing  ErrorCode = "base_missing"
	BaseInvalid  ErrorCode = "base_invalid"
	BadScheme    ErrorCode = "scheme"
	Credentials  ErrorCode = "credentials"
	Placeholder  ErrorCode = "placeholder"
	TenantNeeded ErrorCode = "tenant_missing"
)

// Error 是契约校验失败；调用方按 Code 决定用户可见文案，不解析消息文本。
type Error struct {
	Code ErrorCode
}

func (e *Error) Error() string { return "pagelinks: " + string(e.Code) }

func fail(code ErrorCode) error { return &Error{Code: code} }

// ValidateBase 校验部署级页面根地址。缺省/空值由调用方决定是否允许；
// 这里只判断「给定值是否可用」，非法值一律拒绝，不静默回退。
func ValidateBase(base string) error {
	if strings.TrimSpace(base) == "" {
		return fail(BaseMissing)
	}
	parsed, err := url.Parse(strings.TrimSpace(base))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return fail(BaseInvalid)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fail(BadScheme)
	}
	if parsed.User != nil {
		return fail(Credentials)
	}
	if isPlaceholder(parsed.Hostname()) {
		return fail(Placeholder)
	}
	return nil
}

// Resolve 把页面根地址、页面路径、租户与可选令牌拼成最终链接。
// base 自带的 query/hash 会被清除；path 必须是代码内的固定路径；
// 输出只带 tenant_id 与（有令牌时）token，不携带 api_base/issuer。
func Resolve(base, path, tenantID, token string) (string, error) {
	base = strings.TrimSpace(base)
	if base == "" {
		return "", fail(BaseMissing)
	}
	if err := ValidateBase(base); err != nil {
		return "", err
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return "", fail(TenantNeeded)
	}
	if !strings.HasPrefix(path, "/") {
		return "", fail(BaseInvalid)
	}

	parsed, _ := url.Parse(base)
	parsed.Path = strings.TrimRight(parsed.Path, "/") + path
	parsed.RawPath = ""
	parsed.RawQuery = ""
	parsed.Fragment = ""
	values := url.Values{}
	values.Set("tenant_id", tenantID)
	if token != "" {
		values.Set("token", token)
	}
	parsed.RawQuery = values.Encode()
	return parsed.String(), nil
}

// isPlaceholder 拒绝部署占位与非公网地址；localhost/127.0.0.1 是显式的本地开发覆盖，
// 与 *.example.* / *.test / *.internal / 私网地址的生产占位规则区分开。
func isPlaceholder(rawHost string) bool {
	host := strings.ToLower(strings.Trim(rawHost, "[]"))
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	if strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".test") {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels) >= 2 && labels[len(labels)-2] == "example" {
		switch labels[len(labels)-1] {
		case "com", "org", "net", "test":
			return true
		}
	}
	return false
}
