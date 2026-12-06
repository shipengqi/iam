package domain

import (
	"errors"
	"strings"
)

// ErrInvalidTenantDomain 表示输入不是可用于租户发现的 DNS 域名。
// 这里只描述事实；HTTP 状态码由调用方 seam 映射。
var ErrInvalidTenantDomain = errors.New("invalid tenant domain")

// NormalizeTenantDomain 把租户域名归一到可比较形式：去空白、小写、去末尾根点。
// 它不做合法性判定；ValidateTenantDomain 是唯一校验入口。
func NormalizeTenantDomain(value string) string {
	domain := strings.ToLower(strings.TrimSpace(value))
	return strings.TrimSuffix(domain, ".")
}

// ValidateTenantDomain 校验租户绑定域名。域名是 DNS 名称，不含 scheme、端口、路径；
// 单标签（如 localhost）允许，便于本地与私有部署。
func ValidateTenantDomain(value string) error {
	domain := NormalizeTenantDomain(value)
	if domain == "" || len(domain) > 253 {
		return ErrInvalidTenantDomain
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || !isAlphaNum(label[0]) || !isAlphaNum(label[len(label)-1]) {
			return ErrInvalidTenantDomain
		}
		for i := 1; i < len(label)-1; i++ {
			c := label[i]
			if !isAlphaNum(c) && c != '-' {
				return ErrInvalidTenantDomain
			}
		}
	}
	return nil
}

// TenantDomainFromEmail 从邮箱标识取出域名部分。非邮箱输入返回空串，
// 调用方据此判断是否需要做域名发现，而不是把用户名当域名。
func TenantDomainFromEmail(identifier string) string {
	at := strings.LastIndex(identifier, "@")
	if at <= 0 || at == len(identifier)-1 || strings.Contains(identifier[:at], "@") {
		return ""
	}
	return NormalizeTenantDomain(identifier[at+1:])
}

func isAlphaNum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}
