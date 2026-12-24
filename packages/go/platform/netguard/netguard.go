// Package netguard 拥有 IAM 主动出网（域名验证、Webhook 投递）唯一的一套
// 目标地址规则：只允许可路由的公网单播地址。
//
// 规则只有一套，不按调用点各写一份：内置 IsLoopback/IsPrivate/IsLinkLocal*/
// IsMulticast 先跑，再用显式前缀补齐容易被漏掉的保留段（CGNAT、文档/基准/
// 保留实验段、NAT64 与 6to4 等可映射回内网的 IPv6 前缀）。
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// ErrTargetBlocked 表示出网目标解析到非公网地址（环回、私有、链路本地、
// CGNAT、保留段或云元数据），必须在建立连接前拒绝。
var ErrTargetBlocked = errors.New("netguard: target is not a public address")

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

// SafeDialContext 返回带拨号期公网 IP 校验的 DialContext：
// 先解析并校验全部结果（任一非公网即整体拒绝，阻断 DNS rebinding），再固定连到已校验的 IP。
func SafeDialContext(lookup LookupFunc, dial DialFunc) DialFunc {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	if dial == nil {
		d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
		dial = d.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrTargetBlocked, addr)
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if !IsPublicAddr(ip) {
				return nil, fmt.Errorf("%w: %s", ErrTargetBlocked, host)
			}
			return dial(ctx, network, net.JoinHostPort(host, port))
		}
		addresses, err := lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(addresses) == 0 {
			return nil, fmt.Errorf("%w: %s resolved no addresses", ErrTargetBlocked, host)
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

// NewPublicHTTPClient 构造禁止代理、禁止重定向并在拨号期强制公网 IP 的出网 HTTP 客户端。
func NewPublicHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	dialTimeout := timeout
	if dialTimeout > 5*time.Second {
		dialTimeout = 5 * time.Second
	}
	dialer := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           SafeDialContext(net.DefaultResolver.LookupIPAddr, dialer.DialContext),
			TLSHandshakeTimeout:   dialTimeout,
			ResponseHeaderTimeout: timeout,
			ExpectContinueTimeout: time.Second,
			MaxIdleConns:          64,
			IdleConnTimeout:       90 * time.Second,
			ForceAttemptHTTP2:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
