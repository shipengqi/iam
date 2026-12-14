// Package domainverify 实现 RFC 9728 protected resource metadata 的安全拉取。
//
// IAM 会主动访问应用控制的域名，因此这里是 SSRF 边界：只允许 HTTPS 公网域名，
// 解析后逐 IP 校验，并用同一个 IP 完成连接以阻断 DNS rebinding。
package domainverify

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	// ProtectedResourcePath 是 RFC 9728 §1.2 的 well-known 路径。
	ProtectedResourcePath = "/.well-known/oauth-protected-resource"
	maxBodyBytes          = 64 * 1024
)

var (
	ErrInvalidDomain = errors.New("domainverify: invalid domain")
	ErrBlockedTarget = errors.New("domainverify: target address is not public")
	ErrInvalidDoc    = errors.New("domainverify: invalid protected resource metadata")
)

// Document 是验证所需的最小 RFC 9728 元数据子集。
type Document struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	IAMChallenge           string   `json:"iam_challenge"`
}

// Fetcher 是服务层唯一依赖；测试可注入确定性实现，生产只有 HTTPFetcher。
type Fetcher interface {
	Fetch(ctx context.Context, domain string) (Document, error)
}

// ValidDomain 只接受 ASCII 小写公网主机名：无 scheme、无端口、无路径、
// 无 userinfo、无 IP 直连。挑战值验证依赖逐码点相等，因此不做 IDN 归一化。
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

func publicIP(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	return ip.To4() != nil || ip.To16() != nil
}

type lookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// HTTPFetcher 是唯一的出网实现：解析与连接绑定同一个 IP。
type HTTPFetcher struct {
	client *http.Client
}

var _ Fetcher = (*HTTPFetcher)(nil)

func NewHTTPFetcher() *HTTPFetcher {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return newHTTPFetcher(net.DefaultResolver.LookupIPAddr, dialer.DialContext)
}

func newHTTPFetcher(lookup lookupFunc, dial dialFunc) *HTTPFetcher {
	transport := &http.Transport{
		// 目标由租户配置的任意域名决定，不复用空闲连接以免长期占用 TLS 连接。
		DisableKeepAlives:     true,
		MaxIdleConns:          1,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       5 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil || port != "443" || net.ParseIP(host) != nil {
				return nil, ErrBlockedTarget
			}
			addresses, err := lookup(ctx, host)
			if err != nil || len(addresses) == 0 {
				return nil, ErrBlockedTarget
			}
			// 任一返回地址不可信就整体拒绝：只挑安全 IP 会留下 DNS 轮换窗口。
			for _, address := range addresses {
				if !publicIP(address.IP) {
					return nil, ErrBlockedTarget
				}
			}
			chosen := net.JoinHostPort(addresses[0].IP.String(), port)
			return dial(ctx, network, chosen)
		},
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return errors.New("domainverify: too many redirects")
			}
			previous := via[len(via)-1]
			if req.URL.Scheme != "https" || req.URL.Host != previous.URL.Host {
				return errors.New("domainverify: cross-domain redirect")
			}
			return nil
		},
	}
	return &HTTPFetcher{client: client}
}

func (f *HTTPFetcher) Fetch(ctx context.Context, domain string) (Document, error) {
	if !ValidDomain(domain) {
		return Document{}, ErrInvalidDomain
	}
	if f == nil || f.client == nil {
		return Document{}, errors.New("domainverify: fetcher is not configured")
	}
	url := "https://" + domain + ProtectedResourcePath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Document{}, err
	}
	// 不携带任何 IAM 内部凭据；只做一次公开 GET。
	resp, err := f.client.Do(req)
	if err != nil {
		return Document{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Document{}, fmt.Errorf("domainverify: HTTP %d", resp.StatusCode)
	}
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return Document{}, ErrInvalidDoc
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil || len(body) > maxBodyBytes {
		return Document{}, ErrInvalidDoc
	}
	var doc Document
	if err := json.Unmarshal(body, &doc); err != nil {
		return Document{}, ErrInvalidDoc
	}
	return doc, nil
}

// ValidateChallenge 同时校验 resource 精确相等与一次性挑战值回显。
// 不做 Unicode/URI 归一化：https://api.example.com 与带尾斜杠不是同一个资源。
func ValidateChallenge(doc Document, domain, challenge string) error {
	if doc.Resource != "https://"+domain {
		return fmt.Errorf("%w: resource mismatch", ErrInvalidDoc)
	}
	if challenge == "" || subtle.ConstantTimeCompare([]byte(doc.IAMChallenge), []byte(challenge)) != 1 {
		return fmt.Errorf("%w: challenge mismatch", ErrInvalidDoc)
	}
	return nil
}
