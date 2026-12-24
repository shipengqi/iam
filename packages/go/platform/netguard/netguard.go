// Package netguard 拥有 IAM 主动出网（域名验证、Webhook 投递、联邦/品牌 URL 校验）
// 唯一的一套目标地址与拨号期 SSRF 规则：只允许可路由的公网单播地址与合规公网主机名。
//
// 规则只有一套，不按调用点各写一份：
//   - IP 校验：内置 IsLoopback/IsPrivate/IsLinkLocal*/IsMulticast + 保留前缀（CGNAT、
//     文档/基准/保留实验段、NAT64、6to4、Teredo），4-in-6 先 Unmap，带 zone 一律拒绝；
//   - 主机名校验：ASCII 小写公网 DNS 名 + 规范保留主机名/后缀黑名单；
//   - 写入期校验：ValidateURL 按调用方 URLPolicy 统一执行 scheme/userinfo/port/host/DNS 校验；
//   - 拨号期出网：NewHTTPClient 无条件禁用 Proxy（Proxy: nil），先校验全部解析地址再固定连接，
//     支持多 IP 依次回退并阻断 DNS rebinding。
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var (
	// ErrTargetBlocked 表示出网目标解析到非公网地址、命中禁止端口或无法确认公网目标，
	// 必须在建立连接前拒绝。
	ErrTargetBlocked = errors.New("netguard: target is not a public address")
	// ErrInvalidURL 表示输入不是带有效主机的绝对 URL。
	ErrInvalidURL = errors.New("netguard: invalid url")
	// ErrCredentialsNotAllowed 表示 URL 内嵌了 userinfo 凭据。
	ErrCredentialsNotAllowed = errors.New("netguard: url credentials are not allowed")
	// ErrSchemeNotAllowed 表示 URL scheme 不在策略允许集合内。
	ErrSchemeNotAllowed = errors.New("netguard: url scheme is not allowed")
	// ErrPortNotAllowed 表示策略禁止显式端口但 URL 携带了端口。
	ErrPortNotAllowed = errors.New("netguard: explicit port is not allowed")
	// ErrHostNotPublic 表示主机名语法非法、为保留/内网名称或策略禁止 IP 字面量。
	ErrHostNotPublic = errors.New("netguard: host is not a public hostname")
	// ErrResolveFailed 表示写入期 DNS 预解析失败或未返回地址。
	ErrResolveFailed = errors.New("netguard: host cannot be resolved")
)

// LookupFunc 与 DialFunc 抽象解析与拨号，便于各调用点共享拨号期 SSRF 守卫与单测注入。
type LookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// nonPublicPrefixes 覆盖 netip 内置判定之外的保留段。
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // 本网络
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT（RFC 6598）
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF 协议分配
	netip.MustParsePrefix("192.0.2.0/24"),    // 文档段 TEST-NET-1
	netip.MustParsePrefix("192.88.99.0/24"),  // 6to4 中继
	netip.MustParsePrefix("198.18.0.0/15"),   // 基准测试段
	netip.MustParsePrefix("198.51.100.0/24"), // 文档段 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // 文档段 TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // 保留 + 广播
	netip.MustParsePrefix("::/128"),          // 未指定
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64，可映射回 IPv4 内网
	netip.MustParsePrefix("64:ff9b:1::/48"),  // 本地 NAT64
	netip.MustParsePrefix("100::/64"),        // 丢弃专用段
	netip.MustParsePrefix("2001::/32"),       // Teredo
	netip.MustParsePrefix("2001:db8::/32"),   // 文档段
	netip.MustParsePrefix("2002::/16"),       // 6to4，可内嵌 IPv4 内网
}

// reservedHosts 是形式上是主机名、但永远不该作为公网出网目标的名称。
var reservedHosts = map[string]struct{}{
	"localhost":                {},
	"metadata":                 {},
	"metadata.google.internal": {},
}

// reservedHostSuffixes 是保留给本机、局域网或云元数据的域名后缀。
var reservedHostSuffixes = []string{
	".localhost", ".local", ".internal", ".localdomain", ".home.arpa", ".metadata",
}

// IsPublicAddr 判定一个已解析地址是否可作为出网目标。
// 4-in-6（::ffff:10.0.0.5）先 Unmap，否则 IPv4 规则会被 IPv6 前缀绕过；
// 带 zone 的地址（如 fe80::1%eth0）一律拒绝。
func IsPublicAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() ||
		addr.IsLoopback() || addr.IsUnspecified() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return false
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

// IsPublicIP 是 net.IP 形式的便捷入口（拨号/解析结果仍使用 net.IP）。
func IsPublicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	return IsPublicAddr(addr)
}

// ValidDomain 只接受 ASCII 小写 DNS 主机名：无 scheme、无端口、无路径、无 userinfo、
// 无尾点、无 IP 直连，至少两级标签。不做 IDN 归一化以保证逐码点比较语义。
func ValidDomain(domain string) bool {
	if domain == "" || len(domain) > 253 || domain != strings.ToLower(domain) || strings.HasSuffix(domain, ".") {
		return false
	}
	if net.ParseIP(domain) != nil || strings.ContainsAny(domain, ":@/?#") {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// IsReservedHost 判定主机名是否命中本机、内网或云元数据保留名称/后缀。
func IsReservedHost(host string) bool {
	normalized := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if normalized == "" {
		return true
	}
	if _, blocked := reservedHosts[normalized]; blocked {
		return true
	}
	for _, suffix := range reservedHostSuffixes {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

// IsPublicDomain 判定主机名是否同时满足合法 ASCII DNS 语法且不属于保留/内网后缀。
func IsPublicDomain(domain string) bool {
	return ValidDomain(domain) && !IsReservedHost(domain)
}

// URLPolicy 描述写入期出网 URL 校验的策略参数。
type URLPolicy struct {
	// Schemes 是允许的 scheme 白名单（不区分大小写）；为空时默认仅允许 https。
	Schemes []string
	// AllowIP 允许公网 IP 字面量（非公网 IP 仍一律拒绝）。
	AllowIP bool
	// AllowPort 允许显式端口（如 https://idp.example.com:8443）。
	AllowPort bool
	// ResolveDNS 为 true 时在写入期解析域名并校验全部返回地址均为公网 IP。
	ResolveDNS bool
	// DNSTimeout 是写入期 DNS 预解析超时（默认 3 秒）。
	DNSTimeout time.Duration
	// Lookup 可注入确定性 DNS 解析器；为空时使用 net.DefaultResolver.LookupIPAddr。
	Lookup LookupFunc
}

// ValidateURL 按策略校验出网 URL，返回规范化解析后的 *url.URL。
func ValidateURL(ctx context.Context, raw string, policy URLPolicy) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return nil, ErrInvalidURL
	}
	if u.User != nil {
		return nil, ErrCredentialsNotAllowed
	}
	schemes := policy.Schemes
	if len(schemes) == 0 {
		schemes = []string{"https"}
	}
	if !hasScheme(u.Scheme, schemes) {
		return nil, ErrSchemeNotAllowed
	}
	if !policy.AllowPort && u.Port() != "" {
		return nil, ErrPortNotAllowed
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return nil, ErrInvalidURL
	}
	if IsReservedHost(host) {
		return nil, fmt.Errorf("%w: %s", ErrHostNotPublic, host)
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if !policy.AllowIP {
			return nil, fmt.Errorf("%w: ip literal %s", ErrHostNotPublic, host)
		}
		if !IsPublicAddr(addr) {
			return nil, fmt.Errorf("%w: %s", ErrTargetBlocked, host)
		}
		return u, nil
	}
	if !ValidDomain(host) {
		return nil, fmt.Errorf("%w: %s", ErrHostNotPublic, host)
	}
	if policy.ResolveDNS {
		timeout := policy.DNSTimeout
		if timeout <= 0 {
			timeout = 3 * time.Second
		}
		lookup := policy.Lookup
		if lookup == nil {
			lookup = net.DefaultResolver.LookupIPAddr
		}
		lookupCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		addresses, lookupErr := lookup(lookupCtx, host)
		if lookupErr != nil || len(addresses) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrResolveFailed, host)
		}
		for _, address := range addresses {
			if !IsPublicIP(address.IP) {
				return nil, fmt.Errorf("%w: %s resolved to %s", ErrTargetBlocked, host, address.IP)
			}
		}
	}
	return u, nil
}

func hasScheme(scheme string, allowed []string) bool {
	for _, candidate := range allowed {
		if strings.EqualFold(scheme, candidate) {
			return true
		}
	}
	return false
}

// DialOptions 配置拨号期 SSRF 守卫的附加约束与测试注入点。
type DialOptions struct {
	Lookup        LookupFunc
	Dial          DialFunc
	AllowedPort   string
	DenyIPLiteral bool
}

// SafeDialContext 返回带拨号期公网 IP 校验的 DialContext：
// 先解析并校验全部结果（任一非公网即整体拒绝，阻断 DNS rebinding），再固定连到已校验的 IP。
func SafeDialContext(lookup LookupFunc, dial DialFunc) DialFunc {
	return SafeDialContextWithOptions(DialOptions{Lookup: lookup, Dial: dial})
}

// SafeDialContextWithOptions 支持端口限定与禁止 IP 直连的拨号期公网校验。
func SafeDialContextWithOptions(opts DialOptions) DialFunc {
	lookup := opts.Lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	dial := opts.Dial
	if dial == nil {
		d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		dial = d.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrTargetBlocked, addr)
		}
		if opts.AllowedPort != "" && port != opts.AllowedPort {
			return nil, fmt.Errorf("%w: port %s not allowed", ErrTargetBlocked, port)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if opts.DenyIPLiteral || !IsPublicAddr(ip) {
				return nil, fmt.Errorf("%w: %s", ErrTargetBlocked, host)
			}
			return dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}
		if IsReservedHost(host) {
			return nil, fmt.Errorf("%w: %s", ErrTargetBlocked, host)
		}
		addresses, err := lookup(ctx, host)
		if err != nil || len(addresses) == 0 {
			return nil, fmt.Errorf("%w: %s lookup failed: %v", ErrTargetBlocked, host, err)
		}
		valid := make([]netip.Addr, 0, len(addresses))
		for _, ipAddr := range addresses {
			parsed, ok := netip.AddrFromSlice(ipAddr.IP)
			if !ok || !IsPublicAddr(parsed) {
				return nil, fmt.Errorf("%w: %s resolved to %s", ErrTargetBlocked, host, ipAddr.IP)
			}
			valid = append(valid, parsed.Unmap())
		}
		var lastErr error
		for _, ip := range valid {
			conn, dialErr := dial(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// ClientOptions 配置公网出网 HTTP 客户端。Proxy 恒为 nil，不可覆盖。
type ClientOptions struct {
	Timeout                time.Duration
	DialTimeout            time.Duration
	DisableKeepAlives      bool
	MaxIdleConns           int
	MaxIdleConnsPerHost    int
	IdleConnTimeout        time.Duration
	AllowedPort            string
	DenyIPLiteral          bool
	SameHostHTTPSRedirects int
	Lookup                 LookupFunc
	Dial                   DialFunc
}

// NewHTTPClient 构造强制 Proxy: nil、拨号期公网校验与受控重定向策略的出网 HTTP 客户端。
func NewHTTPClient(opts ClientOptions) *http.Client {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = timeout
		if dialTimeout > 5*time.Second {
			dialTimeout = 5 * time.Second
		}
	}
	dial := opts.Dial
	if dial == nil {
		keepAlive := 30 * time.Second
		if opts.DisableKeepAlives {
			keepAlive = -1
		}
		d := &net.Dialer{Timeout: dialTimeout, KeepAlive: keepAlive}
		dial = d.DialContext
	}
	maxIdle := opts.MaxIdleConns
	if maxIdle <= 0 {
		if opts.DisableKeepAlives {
			maxIdle = 1
		} else {
			maxIdle = 64
		}
	}
	idleTimeout := opts.IdleConnTimeout
	if idleTimeout <= 0 {
		if opts.DisableKeepAlives {
			idleTimeout = 5 * time.Second
		} else {
			idleTimeout = 90 * time.Second
		}
	}
	transport := &http.Transport{
		// 显式禁用代理：走 HTTP_PROXY/HTTPS_PROXY 会绕过拨号期公网校验。
		Proxy: nil,
		DialContext: SafeDialContextWithOptions(DialOptions{
			Lookup:        opts.Lookup,
			Dial:          dial,
			AllowedPort:   opts.AllowedPort,
			DenyIPLiteral: opts.DenyIPLiteral,
		}),
		DisableKeepAlives:     opts.DisableKeepAlives,
		MaxIdleConns:          maxIdle,
		MaxIdleConnsPerHost:   opts.MaxIdleConnsPerHost,
		IdleConnTimeout:       idleTimeout,
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     !opts.DisableKeepAlives,
	}
	maxRedirects := opts.SameHostHTTPSRedirects
	checkRedirect := func(req *http.Request, via []*http.Request) error {
		if maxRedirects <= 0 {
			return http.ErrUseLastResponse
		}
		if len(via) >= maxRedirects {
			return errors.New("netguard: too many redirects")
		}
		previous := via[len(via)-1]
		if req.URL.Scheme != "https" || req.URL.Host != previous.URL.Host {
			return errors.New("netguard: cross-domain redirect")
		}
		return nil
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: checkRedirect,
	}
}

// NewPublicHTTPClient 构造禁止代理、禁止重定向并在拨号期强制公网 IP 的出网 HTTP 客户端。
func NewPublicHTTPClient(timeout time.Duration) *http.Client {
	return NewHTTPClient(ClientOptions{Timeout: timeout})
}
