// HTTP introspect 客户端：把资源端的鉴权判定委托给 auth-service。
//
// 边界（与 gRPC Authorizer 一致）：
//   - 本 SDK 不做本地 Enforce、不缓存策略、不本地验签：决策权唯一在 auth-service。
//     本地验签会让权限收回出现"谁权威"分叉，也会绕过 RBAC/ABAC 策略变更。
//   - 身份从 token 解析，IntrospectInput 不接受 user_id，调用方无法伪造身份。
//   - 策略拒绝（allowed=false）是正常决策结果；认证失败（error_code 非空）
//     与系统不可用（传输/5xx）分开返回，交给资源端 fail-closed。
package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// IntrospectInput 是一次集中鉴权判定所需的全部输入。
// Token 由调用方从请求 Authorization 头透传；身份字段一律由服务端解析。
type IntrospectInput struct {
	Token              string
	Audience           string            // 可选 OAuth 受众（如 https://orders.example.com）；空时沿用 introspector 默认配置或 Resource
	Resource           string            // 路由模板，如 /api/v1/orders/:id
	Action             string            // 小写 HTTP method
	OrgID              string            // 可选组织作用域
	Attrs              map[string]string // 可选 ABAC 属性；内置属性由服务端覆盖
	PermissionResource string            // 可选语义权限码（如 orders:read）
	PermissionAction   string            // 可选语义动作（如 read）
	// DPoP 是资源端为 DPoP-bound token 转发的持有证明；Method/URL 是被保护请求的原始值。
	DPoP       string
	DPoPMethod string
	DPoPURL    string
}

// Decider 是资源端中间件所需的最小决策 seam。
// HTTPIntrospector 经 HTTP 端点实现；gRPC Authorizer 可经薄适配实现。
type Decider interface {
	Decide(ctx context.Context, in IntrospectInput) (Decision, error)
}

// HTTPIntrospector 调用 auth-service 的 POST /oauth2/authorize-check。
// 与 gRPC Authorize 共用同一份服务端决策逻辑，两条路径结论一致。
type HTTPIntrospector struct {
	endpoint string
	http     *http.Client
	// resource server 的 OAuth confidential client 凭证（RFC 7662）。
	// 生产必须配置；未配置时请求不带调用方身份，服务端 fail-closed 返回 401。
	tenantID string
	clientID string
	secret   string
	// audience 是本资源服务器登记的 OAuth 受众（如 https://orders.example.com）；
	// 缺省时由请求入参或 Resource 字段决定。
	audience string
}

// IntrospectOption 配置 introspect 客户端；未配置凭证的客户端只能连允许匿名的测试服务端。
type IntrospectOption func(*HTTPIntrospector)

// WithResourceServerCredentials 设置调用方 client_secret_basic 凭证与租户。
func WithResourceServerCredentials(tenantID, clientID, secret string) IntrospectOption {
	return func(i *HTTPIntrospector) {
		i.tenantID, i.clientID, i.secret = tenantID, clientID, secret
	}
}

// WithResourceAudience 设置本资源服务器的默认 OAuth 受众，与路由模板 Resource 分离。
func WithResourceAudience(audience string) IntrospectOption {
	return func(i *HTTPIntrospector) {
		i.audience = strings.TrimSpace(audience)
	}
}

// NewHTTPIntrospector 用 auth-service 基址构造客户端。
// 调用方可传入带 TLS/mTLS 配置的 http.Client；nil 时使用 2s 超时的默认客户端。
func NewHTTPIntrospector(baseURL string, client *http.Client, opts ...IntrospectOption) (*HTTPIntrospector, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return nil, fmt.Errorf("sdk: introspector base URL is required")
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("sdk: invalid introspector base URL %q", baseURL)
	}
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	i := &HTTPIntrospector{endpoint: base + "/oauth2/authorize-check", http: client}
	for _, opt := range opts {
		opt(i)
	}
	return i, nil
}

// Decide 把 token + 资源模板 + 动作交给 auth-service 判定。
// 返回 error 只表示"无法取得可信结论"（传输失败、5xx、坏响应）；
// 认证失败以 Decision.ErrorCode 返回，策略拒绝以 Decision.Allowed=false 返回。
func (i *HTTPIntrospector) Decide(ctx context.Context, in IntrospectInput) (Decision, error) {
	if i == nil || i.endpoint == "" || i.http == nil {
		return Decision{}, fmt.Errorf("sdk: http introspector not configured")
	}
	if strings.TrimSpace(in.Token) == "" || strings.TrimSpace(in.Resource) == "" || strings.TrimSpace(in.Action) == "" {
		return Decision{ErrorCode: "VALIDATION_ERROR"}, nil
	}

	audience := strings.TrimSpace(in.Audience)
	if audience == "" {
		audience = i.audience
	}
	body, err := json.Marshal(struct {
		TenantID           string            `json:"tenant_id,omitempty"`
		Token              string            `json:"token"`
		Audience           string            `json:"audience,omitempty"`
		Resource           string            `json:"resource"`
		Action             string            `json:"action"`
		OrgID              string            `json:"org_id,omitempty"`
		Attrs              map[string]string `json:"attrs,omitempty"`
		PermissionResource string            `json:"permission_resource,omitempty"`
		PermissionAction   string            `json:"permission_action,omitempty"`
		DPoP               string            `json:"dpop,omitempty"`
		DPoPMethod         string            `json:"dpop_method,omitempty"`
		DPoPURL            string            `json:"dpop_url,omitempty"`
	}{i.tenantID, in.Token, audience, in.Resource, strings.ToLower(in.Action), in.OrgID, in.Attrs,
		strings.TrimSpace(in.PermissionResource), strings.TrimSpace(in.PermissionAction),
		in.DPoP, in.DPoPMethod, in.DPoPURL})
	if err != nil {
		return Decision{}, fmt.Errorf("sdk: encode introspect request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, i.endpoint, bytes.NewReader(body))
	if err != nil {
		return Decision{}, fmt.Errorf("sdk: build introspect request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if i.clientID != "" {
		// 调用方凭证占据 Authorization；被检查的 token 只在 body 中传递，
		// 避免把「调用方身份」和「被检查对象」混在同一个 header。
		req.SetBasicAuth(url.QueryEscape(i.clientID), url.QueryEscape(i.secret))
	} else {
		req.Header.Set("Authorization", "Bearer "+in.Token)
	}

	resp, err := i.http.Do(req)
	if err != nil {
		return Decision{}, fmt.Errorf("sdk: introspect request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Decision{}, fmt.Errorf("sdk: read introspect response: %w", err)
	}

	var wire struct {
		Success bool `json:"success"`
		Data    *struct {
			Allowed       bool     `json:"allowed"`
			UserID        string   `json:"user_id"`
			TenantID      string   `json:"tenant_id"`
			Roles         []string `json:"roles"`
			ActorType     string   `json:"actor_type"`
			PolicyVersion int64    `json:"policy_version"`
		} `json:"data"`
		Error *struct {
			Code            string         `json:"code"`
			Message         string         `json:"message"`
			Details         map[string]any `json:"details"`
			OAuthError      string         `json:"error"`
			OAuthDescriptor string         `json:"error_description"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return Decision{}, fmt.Errorf("sdk: decode introspect response: %w", err)
	}
	// 标准 OAuth 错误是顶层 error 字符串；平台 envelope 的 error 是对象。
	// 分两次解析避免同名字段在 encoding/json 中互相冲突。
	var oauthError struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &oauthError)

	// 401 = 认证失败：error_code 在 details 中携带服务端原始码（如 TOKEN_EXPIRED）。
	// 这是可诊断的决策结果，不是传输错误；资源端按 401 拒绝即可。
	if resp.StatusCode == http.StatusUnauthorized {
		code := "UNAUTHORIZED"
		if oauthError.Error != "" {
			code = oauthError.Error
		}
		if wire.Error != nil {
			if wire.Error.Code != "" {
				code = wire.Error.Code
			}
			if wire.Error.OAuthError != "" {
				code = wire.Error.OAuthError
			}
			if detail, ok := wire.Error.Details["error_code"].(string); ok && detail != "" {
				code = detail
			}
		}
		return Decision{ErrorCode: code}, nil
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return Decision{}, fmt.Errorf("sdk: introspect HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if !wire.Success || wire.Data == nil {
		return Decision{}, fmt.Errorf("sdk: introspect response has no decision data")
	}
	return Decision{
		Allowed: wire.Data.Allowed, UserID: wire.Data.UserID, TenantID: wire.Data.TenantID,
		Roles: wire.Data.Roles, ActorType: wire.Data.ActorType, PolicyVersion: wire.Data.PolicyVersion,
	}, nil
}

var _ Decider = (*HTTPIntrospector)(nil)
