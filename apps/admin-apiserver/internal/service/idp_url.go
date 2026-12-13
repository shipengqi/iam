package service

import (
	"net"
	"net/url"
	"strings"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/domainverify"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// IdP 配置里的 URL 是租户可控的出网目标：auth-service 会按这些地址做 OIDC 发现、
// CAS 票据校验、LDAP 绑定、微信/支付宝取用户信息。写入时就在这里收紧，避免把 IAM
// 变成访问内网、环回或云元数据的跳板（ADMIN-10）。
//
// 规则只有一套，不按 provider 各写一份：
//   - 必须是带主机的绝对 URL，且不带 userinfo；
//   - scheme 只接受调用方显式给出的集合（HTTP 类用 https，目录用 ldaps）；
//   - 主机必须是公网 DNS 名：不接受 IP 字面量（含 IPv6）、保留后缀与云元数据主机名。
//
// 主机名合法性复用 domainverify.ValidDomain，与品牌资产 URL 保持同一套判定，
// 不另立一套“看起来差不多”的正则。
//
// 这里只做写入期的静态校验；域名解析后仍可能指向内网，因此连接期的目标校验
// 属于 auth-service 的职责（见 docs/TODO.md 的联邦出网加固条目）。
const (
	idpURLSchemeHTTPS = "https"
	idpURLSchemeLDAPS = "ldaps"
)

// blockedIdPHosts 是形式上是主机名、但永远不该被当作公网 IdP 的名称。
var blockedIdPHosts = map[string]struct{}{
	"localhost":                {},
	"metadata":                 {},
	"metadata.google.internal": {},
}

// blockedIdPHostSuffixes 是保留给本地/内网的域名后缀。
var blockedIdPHostSuffixes = []string{
	".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".metadata",
}

// idpURLField 是一个待校验的 URL 字段：字段路径用于错误定位，schemes 是允许的 scheme 集合。
type idpURLField struct {
	field   string
	value   string
	schemes []string
}

var (
	idpHTTPSOnly = []string{idpURLSchemeHTTPS}
	idpLDAPSOnly = []string{idpURLSchemeLDAPS}
)

// validateIdPURL 校验单个 IdP URL；空串表示未配置，直接通过。
func validateIdPURL(field, raw string, schemes ...string) *response.APIError {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return response.Invalid(field, "must be an absolute URL with a host")
	}
	if u.User != nil {
		return response.Invalid(field, "must not embed credentials")
	}
	if !hasIdPScheme(u.Scheme, schemes) {
		return response.Invalid(field, "scheme must be "+strings.Join(schemes, " or "))
	}
	host := strings.ToLower(u.Hostname())
	if net.ParseIP(host) != nil {
		return response.Invalid(field, "must use a hostname, not an IP address")
	}
	if !domainverify.ValidDomain(host) || isBlockedIdPHost(host) {
		return response.Invalid(field, "must target a public hostname")
	}
	return nil
}

func hasIdPScheme(scheme string, allowed []string) bool {
	for _, candidate := range allowed {
		if strings.EqualFold(scheme, candidate) {
			return true
		}
	}
	return false
}

func isBlockedIdPHost(host string) bool {
	if _, blocked := blockedIdPHosts[host]; blocked {
		return true
	}
	for _, suffix := range blockedIdPHostSuffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// idpURLFields 列出该 provider 类型配置里全部 URL 字段。
// 只列协议实现真的会发起连接的地址；未实现连接的字段不加限制，避免凭空收窄配置面。
func idpURLFields(providerType string, cfg domain.IdPConfig) []idpURLField {
	switch providerType {
	case "oidc":
		if cfg.OIDC == nil {
			return nil
		}
		return []idpURLField{{"config.oidc.issuer", cfg.OIDC.Issuer, idpHTTPSOnly}}
	case "github":
		if cfg.GitHub == nil {
			return nil
		}
		return []idpURLField{
			{"config.github.api_url", cfg.GitHub.APIURL, idpHTTPSOnly},
			{"config.github.auth_url", cfg.GitHub.AuthURL, idpHTTPSOnly},
			{"config.github.token_url", cfg.GitHub.TokenURL, idpHTTPSOnly},
		}
	case "cas":
		if cfg.CAS == nil {
			return nil
		}
		return []idpURLField{
			{"config.cas.base_url", cfg.CAS.BaseURL, idpHTTPSOnly},
			{"config.cas.service_url", cfg.CAS.ServiceURL, idpHTTPSOnly},
		}
	case "ldap":
		if cfg.LDAP == nil {
			return nil
		}
		// 目录绑定会发送 bind_password，明文 ldap:// 一律不接受。
		return []idpURLField{{"config.ldap.url", cfg.LDAP.URL, idpLDAPSOnly}}
	case "wechat_mp":
		if cfg.WeChatMP == nil {
			return nil
		}
		return []idpURLField{
			{"config.wechat_mp.auth_url", cfg.WeChatMP.AuthURL, idpHTTPSOnly},
			{"config.wechat_mp.api_base_url", cfg.WeChatMP.APIBaseURL, idpHTTPSOnly},
		}
	case "wechat_web":
		if cfg.WeChatWeb == nil {
			return nil
		}
		return []idpURLField{
			{"config.wechat_web.auth_url", cfg.WeChatWeb.AuthURL, idpHTTPSOnly},
			{"config.wechat_web.api_base_url", cfg.WeChatWeb.APIBaseURL, idpHTTPSOnly},
		}
	case "alipay":
		if cfg.Alipay == nil {
			return nil
		}
		return []idpURLField{
			{"config.alipay.auth_url", cfg.Alipay.AuthURL, idpHTTPSOnly},
			{"config.alipay.gateway", cfg.Alipay.Gateway, idpHTTPSOnly},
		}
	case "saml":
		if cfg.SAML == nil {
			return nil
		}
		return []idpURLField{{"config.saml.base_url", cfg.SAML.BaseURL, idpHTTPSOnly}}
	}
	return nil
}

// validateIdPProviderURLs 校验该 provider 的全部 URL 字段，返回第一个不合规的字段。
func validateIdPProviderURLs(providerType string, cfg domain.IdPConfig) *response.APIError {
	for _, f := range idpURLFields(providerType, cfg) {
		if apiErr := validateIdPURL(f.field, f.value, f.schemes...); apiErr != nil {
			return apiErr
		}
	}
	return nil
}

// validateAlipayCertificates 拒绝旧的文件路径字段，并要求公钥或公钥证书二选一。
// 证书内容由 auth-service 直接喂给支付宝 SDK，路径从不让租户决定。
func validateAlipayCertificates(cfg *domain.AlipayIdPConfig) *response.APIError {
	for _, f := range []struct{ field, value string }{
		{"config.alipay.app_cert_path", cfg.AppCertPath},
		{"config.alipay.alipay_public_cert_path", cfg.AlipayPublicCertPath},
		{"config.alipay.alipay_root_cert_path", cfg.AlipayRootCertPath},
	} {
		if strings.TrimSpace(f.value) != "" {
			return response.Invalid(f.field, "certificate paths are not accepted; submit certificate content")
		}
	}
	if strings.TrimSpace(cfg.AlipayPublicKey) == "" && strings.TrimSpace(cfg.AlipayPublicCert) == "" {
		return response.Invalid("config.alipay.alipay_public_key", "alipay public key or public cert content is required")
	}
	return nil
}
