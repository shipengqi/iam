package httpmiddleware

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
)

// SecureCookiePolicy decides whether the SSO cookie must carry the Secure
// attribute. Production deployments terminate TLS at a reverse proxy, so the
// Go process cannot infer the external scheme from r.TLS alone.
//
// The policy is fail-closed: X-Forwarded-Proto is honored only when the direct
// peer (r.RemoteAddr, never the client-controlled X-Forwarded-For) is listed in
// TRUSTED_PROXIES. With no explicit policy the historical TLS-only behavior is
// kept for unit tests and direct deployments.
type SecureCookiePolicy struct {
	forced  *bool
	trusted []netip.Prefix
}

// SecureCookiePolicyFromEnv reads the deployment-level HTTPS policy:
//
//   - COOKIE_SECURE=auto|"" : infer from TLS or a trusted proxy (default)
//     COOKIE_SECURE=true|false : explicitly force the attribute on/off
//   - TRUSTED_PROXIES : comma-separated IPs or CIDRs of allowed TLS terminators
//
// Invalid entries are a startup error; silently ignoring them would widen the
// set of peers allowed to assert an external HTTPS scheme.
func SecureCookiePolicyFromEnv() (SecureCookiePolicy, error) {
	var policy SecureCookiePolicy
	switch strings.ToLower(strings.TrimSpace(os.Getenv("COOKIE_SECURE"))) {
	case "", "auto":
	case "true":
		forced := true
		policy.forced = &forced
	case "false":
		forced := false
		policy.forced = &forced
	default:
		return SecureCookiePolicy{}, fmt.Errorf("httpmiddleware: COOKIE_SECURE must be auto, true or false")
	}
	trusted, err := parseTrustedProxies(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return SecureCookiePolicy{}, err
	}
	policy.trusted = trusted
	return policy, nil
}

// parseTrustedProxies 是 TRUSTED_PROXIES 的唯一解析入口。
// SecureCookiePolicy 与 gin 的 SetTrustedProxies 共用同一份可信网段，
// 避免「Cookie 判定信任代理、ClientIP 却信任任意 XFF」的不一致。
func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	var trusted []netip.Prefix
	for _, item := range strings.Split(strings.TrimSpace(raw), ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			prefix, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("httpmiddleware: invalid TRUSTED_PROXIES entry %q: %w", item, err)
			}
			trusted = append(trusted, prefix.Masked())
			continue
		}
		addr, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("httpmiddleware: invalid TRUSTED_PROXIES entry %q: %w", item, err)
		}
		addr = addr.Unmap()
		trusted = append(trusted, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return trusted, nil
}

// TrustedProxiesFromEnv 返回 gin.SetTrustedProxies 可直接消费的可信网段。
// 空列表表示不信任任何代理头，ClientIP 只取 RemoteAddr——这是生产默认。
func TrustedProxiesFromEnv() ([]string, error) {
	prefixes, err := parseTrustedProxies(os.Getenv("TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		out = append(out, prefix.String())
	}
	return out, nil
}

// MustTrustedProxiesFromEnv 供没有 error 返回的路由构造器使用。
// 非法配置必须在构造期终止启动，不能静默退化为「信任所有代理」。
func MustTrustedProxiesFromEnv() []string {
	proxies, err := TrustedProxiesFromEnv()
	if err != nil {
		panic(err)
	}
	return proxies
}

// Secure reports the cookie attribute for one request. An explicit deployment
// setting wins; otherwise a direct TLS connection is secure, and a forwarded
// https scheme is accepted only from a configured trusted peer. X-Forwarded-Proto
// must be set (not appended to) by that proxy; the last value is used so a
// client-supplied chain cannot pass itself off as the terminator's decision.
func (p SecureCookiePolicy) Secure(r *http.Request) bool {
	if p.forced != nil {
		return *p.forced
	}
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if len(p.trusted) == 0 {
		return false
	}
	host := r.RemoteAddr
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	// 双栈监听下 net.SplitHostPort 可能保留 ::ffff:10.0.0.1 形态；
	// 不 Unmap 会让 IPv4 CIDR 的 Contains 恒为 false。
	ip = ip.Unmap()
	trusted := false
	for _, prefix := range p.trusted {
		if prefix.Contains(ip) {
			trusted = true
			break
		}
	}
	if !trusted {
		return false
	}
	return strings.EqualFold(lastForwardedProto(r.Header.Values("X-Forwarded-Proto")), "https")
}

// lastForwardedProto 取所有 X-Forwarded-Proto 头行中最后一个非空值。
// 客户端可以伪造前置头行，但受信代理写入的值在链尾，不能只读第一条。
func lastForwardedProto(values []string) string {
	proto := ""
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				proto = trimmed
			}
		}
	}
	return proto
}

// SecureFromRequest is the default policy used when no deployment policy has
// been injected. It deliberately ignores forwarded headers.
func SecureFromRequest(r *http.Request) bool {
	return r != nil && r.TLS != nil
}
