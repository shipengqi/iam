// Package netguard 拥有 IAM 主动出网（域名验证、Webhook 投递）唯一的一套
// 目标地址规则：只允许可路由的公网单播地址。
//
// 规则只有一套，不按调用点各写一份：内置 IsLoopback/IsPrivate/IsLinkLocal*/
// IsMulticast 先跑，再用显式前缀补齐容易被漏掉的保留段（CGNAT、文档/基准/
// 保留实验段、NAT64 与 6to4 等可映射回内网的 IPv6 前缀）。
package netguard

import (
	"net"
	"net/netip"
)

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
