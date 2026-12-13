package consumer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// Webhook 是租户配置的出网目标：URL 由管理端写入，worker 在投递时主动连接。
// 因此这里就是 SSRF 边界，规则只有一套，不按调用点各写一份：
//
//   - 单次投递（建连、TLS、发送、读完响应）有硬超时，worker 不会被慢接收方挂住；
//   - 拨号期逐个校验解析结果，任一地址非公网即整体拒绝（阻断 DNS rebinding 与
//     只挑安全 IP 的轮换窗口）；
//   - 连接固定到已校验的那个 IP，TLS 校验与 SNI 仍用原主机名；
//   - 不跟随重定向：接收方该直接 POST 到目标地址，3xx 按失败处理；
//   - 响应体读取有上限，接收方回吐大响应不能变成内存/连接占用。
//
// 写入期校验（admin-apiserver 的 validateWebhookURL）只看到字面量，看不到域名
// 解析结果，所以 https://evil.example.com 解析到 10.0.0.5 只有这里能拦住。
const (
	// webhookTimeout 是单次投递的总时限。
	webhookTimeout = 10 * time.Second
	// webhookDialTimeout 短于总时限，让不可达的目标尽早失败而不是吃满预算。
	webhookDialTimeout = 5 * time.Second
	// webhookMaxResponseBytes 是响应体读取上限，与元数据拉取保持同一量级。
	webhookMaxResponseBytes = 64 << 10
)

// ErrWebhookTargetBlocked 表示订阅地址指向非公网地址（环回、私有、链路本地、
// CGNAT、保留段或云元数据），投递必须在建立连接前失败。
var ErrWebhookTargetBlocked = errors.New("consumer: webhook target is not a public address")

// nonPublicWebhookPrefixes 覆盖 netip 内置判定之外的保留段。内置的
// IsLoopback/IsPrivate/IsLinkLocal*/IsMulticast 先跑，这里补齐容易被漏掉的段：
// CGNAT、文档/基准/保留实验段，以及会绕过 IPv4 判定的 IPv6 转换前缀。
var nonPublicWebhookPrefixes = []netip.Prefix{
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

// isPublicWebhookAddr 判定一个已解析地址是否可作为 Webhook 目标。
// 4-in-6（::ffff:10.0.0.5）先 Unmap，否则 IPv4 规则会被 IPv6 前缀绕过。
func isPublicWebhookAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return false
	}
	for _, prefix := range nonPublicWebhookPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

type webhookLookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)
type webhookDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// NewWebhookClient 返回投递专用客户端。worker 只通过它出网；没有别的默认客户端。
func NewWebhookClient() *http.Client {
	dialer := &net.Dialer{Timeout: webhookDialTimeout, KeepAlive: 30 * time.Second}
	return newWebhookClient(net.DefaultResolver.LookupIPAddr, dialer.DialContext)
}

// newWebhookClient 把解析与拨号拆成两个可注入的函数，测试据此断言
// 「先校验、再连到同一个 IP」，而不需要真的连内网地址。
func newWebhookClient(lookup webhookLookupFunc, dial webhookDialFunc) *http.Client {
	transport := &http.Transport{
		// 显式不继承 HTTP_PROXY：走代理等于把目标校验交给代理，拨号期判定失效。
		Proxy:                 nil,
		DialContext:           webhookDialContext(lookup, dial),
		TLSHandshakeTimeout:   webhookDialTimeout,
		ResponseHeaderTimeout: webhookTimeout,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	return &http.Client{
		Timeout:   webhookTimeout,
		Transport: transport,
		// 3xx 原样返回，由状态码判定当次投递失败；跟随重定向会绕过目标校验。
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// webhookDialContext 是唯一的拨号入口：先解析并校验全部结果，再连接已校验的 IP。
func webhookDialContext(lookup webhookLookupFunc, dial webhookDialFunc) webhookDialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %s", ErrWebhookTargetBlocked, addr)
		}
		// 字面量地址同样要判定：历史行或直接改库都能绕过写入期校验。
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if !isPublicWebhookAddr(ip) {
				return nil, fmt.Errorf("%w: %s", ErrWebhookTargetBlocked, host)
			}
			return dial(ctx, network, net.JoinHostPort(host, port))
		}
		addresses, err := lookup(ctx, host)
		if err != nil || len(addresses) == 0 {
			return nil, fmt.Errorf("%w: %s", ErrWebhookTargetBlocked, host)
		}
		// 任一结果不可信就整体拒绝：只挑安全的那个会留下 DNS 轮换窗口。
		for _, address := range addresses {
			ip, ok := netip.AddrFromSlice(address.IP)
			if !ok || !isPublicWebhookAddr(ip) {
				return nil, fmt.Errorf("%w: %s", ErrWebhookTargetBlocked, host)
			}
		}
		return dial(ctx, network, net.JoinHostPort(addresses[0].IP.String(), port))
	}
}
