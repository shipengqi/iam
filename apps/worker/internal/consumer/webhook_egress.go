package consumer

import (
	"net/http"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/netguard"
)

// Webhook 是租户配置的出网目标：拨号期 SSRF 防护、禁用代理、禁止重定向与多 IP 回退
// 全部由共享深模块 platform/netguard 拥有；本文件只声明 Webhook 投递的超时与响应体上限。
const (
	// webhookTimeout 是单次投递的总时限。
	webhookTimeout = 10 * time.Second
	// webhookDialTimeout 短于总时限，让不可达的目标尽早失败而不是吃满预算。
	webhookDialTimeout = 5 * time.Second
	// webhookMaxResponseBytes 是响应体读取上限，与元数据拉取保持同一量级。
	webhookMaxResponseBytes = 64 << 10
)

// NewWebhookClient 返回投递专用客户端。worker 只通过它出网；没有别的默认客户端。
func NewWebhookClient() *http.Client {
	return newWebhookClient(nil, nil)
}

// newWebhookClient 把解析与拨号经 netguard.ClientOptions 注入，便于单测验证拨号期公网校验。
func newWebhookClient(lookup netguard.LookupFunc, dial netguard.DialFunc) *http.Client {
	return netguard.NewHTTPClient(netguard.ClientOptions{
		Timeout:     webhookTimeout,
		DialTimeout: webhookDialTimeout,
		Lookup:      lookup,
		Dial:        dial,
	})
}
