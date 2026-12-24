// Package domainverify 实现 RFC 9728 protected resource metadata 的安全拉取与跨租户复验调度。
//
// 拨号期公网 IP 校验、禁用代理、端口限制与重定向控制均委托给 platform/netguard；
// 本包由 admin-apiserver（交互式验证）与 worker（跨租户周期复验）共同消费。
package domainverify

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/iam-platform/iam/packages/go/platform/netguard"
)

const (
	// ProtectedResourcePath 是 RFC 9728 §1.2 的 well-known 路径。
	ProtectedResourcePath = "/.well-known/oauth-protected-resource"
	// ValidityPeriod 是验证通过后的默认有效时长（ADR-0013：30 天）。
	ValidityPeriod = 30 * 24 * time.Hour
	// GracePeriod 是到期后的宽限期（ADR-0013：7 天），过期后转为 suspended。
	GracePeriod  = 7 * 24 * time.Hour
	maxBodyBytes = 64 * 1024
)

var (
	ErrInvalidDomain = errors.New("domainverify: invalid domain")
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

// Fetcher 是服务层与调度器唯一依赖；测试可注入确定性实现，生产只有 HTTPFetcher。
type Fetcher interface {
	Fetch(ctx context.Context, domain string) (Document, error)
}

// HTTPFetcher 是唯一的出网实现：通过 netguard.NewHTTPClient 强制 Proxy: nil、仅 443 端口、
// 禁 IP 直连、解析与连接绑定同一公网 IP 及同域 HTTPS 重定向限制。
type HTTPFetcher struct {
	client *http.Client
}

var _ Fetcher = (*HTTPFetcher)(nil)

func NewHTTPFetcher() *HTTPFetcher {
	return newHTTPFetcher(nil, nil)
}

func newHTTPFetcher(lookup netguard.LookupFunc, dial netguard.DialFunc) *HTTPFetcher {
	client := netguard.NewHTTPClient(netguard.ClientOptions{
		Timeout:                5 * time.Second,
		DialTimeout:            5 * time.Second,
		DisableKeepAlives:      true,
		MaxIdleConns:           1,
		MaxIdleConnsPerHost:    1,
		IdleConnTimeout:        5 * time.Second,
		AllowedPort:            "443",
		DenyIPLiteral:          true,
		SameHostHTTPSRedirects: 2,
		Lookup:                 lookup,
		Dial:                   dial,
	})
	return &HTTPFetcher{client: client}
}

func (f *HTTPFetcher) Fetch(ctx context.Context, domain string) (Document, error) {
	if !netguard.IsPublicDomain(domain) {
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
