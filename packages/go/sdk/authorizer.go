// Authorizer 是业务系统接入 IAM 集中鉴权的 Go 客户端。
//
// 设计边界（ARCHITECTURE §3：auth-service 是所有 app 的认证鉴权入口）：
//   - 业务 app 只需把已签发的 token + 资源模板 + 动作交给 Authorize，
//     身份由 auth-service 从 token 解析，调用方无法伪造 userID。
//   - 本 SDK 不做本地 Enforce、不缓存策略：决策权唯一在 auth-service，
//     避免每个 app 一份策略快照带来的"谁权威"分叉。
//   - 支持可选 TLS/mTLS；明文仅用于内网开发。
package sdk

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"
	"time"

	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// AuthorizerConfig 是鉴权客户端配置。
type AuthorizerConfig struct {
	Addr string // auth-service gRPC 地址，如 auth.internal:18090

	// TLS 可选：填 CA/cert/key 路径即启用 mTLS；三者皆空则用明文（仅内网开发）。
	CACertFile string
	CertFile   string
	KeyFile    string
	ServerName string

	Timeout time.Duration // 单次调用超时，默认 2s
}

// AuthRPC 是 Authorizer 所需的最小 gRPC seam（AuthServiceClient 的子集）。
// 只声明实际调用的两个方法，避免调用方为测试桩实现整份大接口。
type AuthRPC interface {
	Authorize(ctx context.Context, in *authpb.AuthorizeRequest, opts ...grpc.CallOption) (*authpb.AuthorizeResponse, error)
	ValidateToken(ctx context.Context, in *authpb.ValidateTokenRequest, opts ...grpc.CallOption) (*authpb.ValidateTokenResponse, error)
}

// Authorizer 经 gRPC 委托 auth-service 做认证 + 资源鉴权。
type Authorizer struct {
	client  AuthRPC
	conn    *grpc.ClientConn
	timeout time.Duration
}

// Decision 是对外暴露的判定结果，隐藏 proto 细节。
type Decision struct {
	Allowed            bool
	UserID             string
	TenantID           string
	IdentityTenantID   string
	PlatformAuthority  bool
	PlatformSuperadmin bool
	Roles              []string
	ActorType          string // user / service；机器主体的 UserID 是 svc_ subject
	PolicyVersion      int64
	ErrorCode          string // 非空表示认证/系统失败；策略拒绝时为空
}

// AuthorizeOption 用于传入可选参数（org_id / 组织属性）。
type AuthorizeOption func(*authpb.AuthorizeRequest)

// WithTargetTenant selects a target; auth requires independent platform authority
// when it differs from the authenticated identity domain.
func WithTargetTenant(tenantID string) AuthorizeOption {
	return func(req *authpb.AuthorizeRequest) { req.TenantId = tenantID }
}

// WithOrgID 指定组织作用域。
func WithOrgID(orgID string) AuthorizeOption {
	return func(r *authpb.AuthorizeRequest) { r.OrgId = orgID }
}

// WithAttrs 传入 ABAC 请求属性（如 request.path、env.remote_ip）。
// 内置属性（user.id / tenant.id / org.id / request.resource / request.action）
// 由 auth-service 强制覆盖，调用方同名 key 无效。
func WithAttrs(attrs map[string]string) AuthorizeOption {
	return func(r *authpb.AuthorizeRequest) {
		if r.Attrs == nil {
			r.Attrs = map[string]string{}
		}
		for k, v := range attrs {
			r.Attrs[k] = v
		}
	}
}

// NewAuthorizer 建立到 auth-service 的连接。调用方负责 Close()。
func NewAuthorizer(ctx context.Context, cfg AuthorizerConfig) (*Authorizer, error) {
	if cfg.Addr == "" {
		return nil, fmt.Errorf("sdk: authorizer addr is required")
	}
	creds, err := authorizerCredentials(cfg)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(cfg.Addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, fmt.Errorf("sdk: connect auth-service: %w", err)
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Authorizer{client: authpb.NewAuthServiceClient(conn), conn: conn, timeout: timeout}, nil
}

// NewAuthorizerFromClient 用已有 AuthRPC 构造（便于复用连接或注入测试桩）。
// 返回的 Authorizer 不持有连接，Close() 为空操作。
func NewAuthorizerFromClient(client AuthRPC, timeout time.Duration) *Authorizer {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Authorizer{client: client, timeout: timeout}
}

func (a *Authorizer) Close() error {
	if a != nil && a.conn != nil {
		return a.conn.Close()
	}
	return nil
}

// Authorize 做认证 + 资源鉴权。resource 传路由模板（如 /api/v1/orders/:id），
// action 传小写 HTTP method。身份从 token 解析，不可伪造。
func (a *Authorizer) Authorize(ctx context.Context, token, resource, action string, opts ...AuthorizeOption) (Decision, error) {
	if a == nil || a.client == nil {
		return Decision{}, fmt.Errorf("sdk: authorizer not configured")
	}
	if token == "" || resource == "" || action == "" {
		return Decision{ErrorCode: "VALIDATION_ERROR"}, nil
	}
	req := &authpb.AuthorizeRequest{Token: token, Resource: resource, Action: action}
	for _, opt := range opts {
		if opt != nil {
			opt(req)
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	resp, err := a.client.Authorize(callCtx, req)
	if err != nil {
		return Decision{}, fmt.Errorf("sdk: authorize call failed: %w", err)
	}
	if resp == nil {
		return Decision{}, fmt.Errorf("sdk: authorize returned nil response")
	}
	return Decision{
		Allowed: resp.GetAllowed(), UserID: resp.GetUserId(), TenantID: resp.GetTenantId(),
		IdentityTenantID: resp.GetIdentityTenantId(), PlatformAuthority: resp.GetPlatformAuthority(), PlatformSuperadmin: resp.GetPlatformSuperadmin(),
		Roles: resp.GetRoles(), ActorType: resp.GetActorType(), PolicyVersion: resp.GetPolicyVersion(), ErrorCode: resp.GetErrorCode(),
	}, nil
}

// ValidateToken 只做服务间身份校验（不鉴权）。用于只需"是谁"的场景。
func (a *Authorizer) ValidateToken(ctx context.Context, token string) (Decision, error) {
	if a == nil || a.client == nil {
		return Decision{}, fmt.Errorf("sdk: authorizer not configured")
	}
	if token == "" {
		return Decision{ErrorCode: "TOKEN_MISSING"}, nil
	}
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	resp, err := a.client.ValidateToken(callCtx, &authpb.ValidateTokenRequest{Token: token})
	if err != nil {
		return Decision{}, fmt.Errorf("sdk: validate token call failed: %w", err)
	}
	if resp == nil {
		return Decision{}, fmt.Errorf("sdk: validate token returned nil response")
	}
	return Decision{
		Allowed: resp.GetValid(), UserID: resp.GetUserId(), TenantID: resp.GetTenantId(),
		Roles: resp.GetRoles(), ActorType: resp.GetActorType(), PolicyVersion: resp.GetPolicyVersion(), ErrorCode: resp.GetErrorCode(),
	}, nil
}

// Decide 让 gRPC Authorizer 也能作为资源端中间件的 Decider：
// 同一份 Decision 语义，不新增第二条鉴权路径。
// gRPC AuthorizeRequest 不承载 DPoP 证明，因此携带 DPoP 时必须 fail-closed，
// 不能静默丢弃证明并放行请求。
func (a *Authorizer) Decide(ctx context.Context, in IntrospectInput) (Decision, error) {
	if strings.TrimSpace(in.DPoP) != "" || strings.TrimSpace(in.DPoPMethod) != "" || strings.TrimSpace(in.DPoPURL) != "" {
		return Decision{}, fmt.Errorf("sdk: gRPC authorizer does not support DPoP verification; use HTTPIntrospector")
	}
	opts := make([]AuthorizeOption, 0, 2)
	if in.OrgID != "" {
		opts = append(opts, WithOrgID(in.OrgID))
	}
	if len(in.Attrs) > 0 {
		opts = append(opts, WithAttrs(in.Attrs))
	}
	if in.PermissionResource != "" || in.PermissionAction != "" {
		opts = append(opts, func(req *authpb.AuthorizeRequest) {
			req.PermissionResource = strings.TrimSpace(in.PermissionResource)
			req.PermissionAction = strings.TrimSpace(in.PermissionAction)
		})
	}
	return a.Authorize(ctx, in.Token, in.Resource, in.Action, opts...)
}

func authorizerCredentials(cfg AuthorizerConfig) (credentials.TransportCredentials, error) {
	if cfg.CACertFile == "" && cfg.CertFile == "" && cfg.KeyFile == "" {
		return insecure.NewCredentials(), nil
	}
	if (cfg.CertFile == "") != (cfg.KeyFile == "") {
		return nil, fmt.Errorf("sdk: cert and key must be provided together")
	}
	tlsCfg, err := authorizerTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(tlsCfg), nil
}

// authorizerTLSConfig 构造 mTLS 客户端配置。未配置 CACertFile 时保持
// RootCAs 为 nil，让 crypto/tls 使用系统根证书；空 CertPool 会拒绝所有服务端证书。
func authorizerTLSConfig(cfg AuthorizerConfig) (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
	if cfg.CACertFile != "" {
		pool := x509.NewCertPool()
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("sdk: read CA cert: %w", err)
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("sdk: invalid CA cert PEM")
		}
		tlsCfg.RootCAs = pool
	}
	if cfg.CertFile != "" {
		pair, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("sdk: load client cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{pair}
	}
	return tlsCfg, nil
}
