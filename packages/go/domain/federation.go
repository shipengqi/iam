package domain

import "encoding/json"

// FederatedIdentity 是外部 IdP 归一化后的身份断言，由各协议适配器输出。
type FederatedIdentity struct {
	Subject string `json:"subject"`
	// SessionIndex 是 SAML AuthnStatement 携带的 IdP 会话索引；仅用于把 IdP 发起的
	// 单点登出精确映射到本次本地会话，不参与身份绑定键。
	SessionIndex string            `json:"session_index,omitempty"`
	Email        string            `json:"email,omitempty"`
	Phone        string            `json:"phone,omitempty"`
	DisplayName  string            `json:"display_name,omitempty"`
	Groups       []string          `json:"groups,omitempty"`
	Claims       map[string]string `json:"claims,omitempty"`
}

// ClaimMapping 把外部 claim 名映射到本地字段；为空时按协议默认值读取。
type ClaimMapping struct {
	Subject     string `json:"subject,omitempty"`
	Email       string `json:"email,omitempty"`
	Phone       string `json:"phone,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Groups      string `json:"groups,omitempty"`
}

type OIDCIdPConfig struct {
	Issuer       string   `json:"issuer"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes,omitempty"`
}

type SAMLIdPConfig struct {
	MetadataXML                string `json:"metadata_xml"`
	BaseURL                    string `json:"base_url,omitempty"`
	EntityID                   string `json:"entity_id,omitempty"`
	NameIDFormat               string `json:"name_id_format,omitempty"`
	WantAssertionsSigned       bool   `json:"want_assertions_signed,omitempty"`
	SignatureVerification      bool   `json:"signature_verification,omitempty"`
	AllowInsecureSOAPEndpoints bool   `json:"allow_insecure_soap_endpoints,omitempty"`
}

type GitHubIdPConfig struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret"`
	Scopes       []string `json:"scopes,omitempty"`
	APIURL       string   `json:"api_url,omitempty"`
	AuthURL      string   `json:"auth_url,omitempty"`
	TokenURL     string   `json:"token_url,omitempty"`
}

type CASIdPConfig struct {
	BaseURL    string `json:"base_url"`
	ServiceURL string `json:"service_url,omitempty"`
}

type LDAPIdPConfig struct {
	URL          string `json:"url"`
	BindDN       string `json:"bind_dn,omitempty"`
	BindPassword string `json:"bind_password,omitempty"`
	BaseDN       string `json:"base_dn"`
	UserFilter   string `json:"user_filter,omitempty"`
	EmailAttr    string `json:"email_attr,omitempty"`
	PhoneAttr    string `json:"phone_attr,omitempty"`
	NameAttr     string `json:"name_attr,omitempty"`
}

// WeChatMPIdPConfig 是微信公众号网页授权（snsapi_userinfo）登录配置。
type WeChatMPIdPConfig struct {
	AppID      string `json:"app_id"`
	AppSecret  string `json:"app_secret"`
	Scope      string `json:"scope,omitempty"`
	AuthURL    string `json:"auth_url,omitempty"`
	APIBaseURL string `json:"api_base_url,omitempty"`
}

// WeChatWebIdPConfig 是微信开放平台网站扫码登录（snsapi_login）配置。
type WeChatWebIdPConfig struct {
	AppID      string `json:"app_id"`
	AppSecret  string `json:"app_secret"`
	Scope      string `json:"scope,omitempty"`
	AuthURL    string `json:"auth_url,omitempty"`
	APIBaseURL string `json:"api_base_url,omitempty"`
}

// AlipayIdPConfig 是支付宝网站登录配置。私钥/公钥/证书一律是 PEM 文本，
// 配置整体由 IDP_ENCRYPTION_KEY 加密存储。
//
// 证书只接受内容，不接受服务器文件路径：路径字段曾让租户配置变成任意文件读取
// 入口（ADMIN-10），因此下面三个 *Path 字段只保留用于识别并拒绝旧配置。
type AlipayIdPConfig struct {
	AppID           string `json:"app_id"`
	PrivateKey      string `json:"private_key"`
	AlipayPublicKey string `json:"alipay_public_key,omitempty"`
	// AppCert / AlipayPublicCert / AlipayRootCert 是证书 PEM 内容（含 BEGIN/END 行）。
	AppCert          string `json:"app_cert,omitempty"`
	AlipayPublicCert string `json:"alipay_public_cert,omitempty"`
	AlipayRootCert   string `json:"alipay_root_cert,omitempty"`
	Scope            string `json:"scope,omitempty"`
	Sandbox          bool   `json:"sandbox,omitempty"`
	AuthURL          string `json:"auth_url,omitempty"`
	Gateway          string `json:"gateway,omitempty"`

	// Deprecated: 服务端文件路径不再被读取，提交即校验失败；改用上面的内容字段。
	AppCertPath          string `json:"app_cert_path,omitempty"`
	AlipayPublicCertPath string `json:"alipay_public_cert_path,omitempty"`
	AlipayRootCertPath   string `json:"alipay_root_cert_path,omitempty"`
}

// IdPConfig 是 IdentityProvider.Config 的 JSON 结构。
type IdPConfig struct {
	// JIT 默认关闭；只有获准租户显式开启才允许首次外部登录建号。
	JITProvisioning bool `json:"jit_provisioning"`
	// Deprecated: 邮箱字符串从不构成身份所有权证明（ADR-0010）。
	// 读取旧配置为 true 时必须忽略；绑定只按来源命名空间 + 稳定 subject。
	LinkByEmail bool                `json:"link_by_email"`
	Mapping     ClaimMapping        `json:"mapping,omitempty"`
	OIDC        *OIDCIdPConfig      `json:"oidc,omitempty"`
	GitHub      *GitHubIdPConfig    `json:"github,omitempty"`
	SAML        *SAMLIdPConfig      `json:"saml,omitempty"`
	CAS         *CASIdPConfig       `json:"cas,omitempty"`
	LDAP        *LDAPIdPConfig      `json:"ldap,omitempty"`
	WeChatMP    *WeChatMPIdPConfig  `json:"wechat_mp,omitempty"`
	WeChatWeb   *WeChatWebIdPConfig `json:"wechat_web,omitempty"`
	Alipay      *AlipayIdPConfig    `json:"alipay,omitempty"`
}

func ParseIdPConfig(raw string) (IdPConfig, error) {
	var cfg IdPConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return IdPConfig{}, err
	}
	return cfg, nil
}
