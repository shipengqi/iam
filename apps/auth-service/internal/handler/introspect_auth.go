package handler

import (
	"context"
	"errors"
	"log/slog"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// ErrIntrospectCallerDenied 表示 introspect 调用方凭证无效或越权。
// 端点统一映射为 401/403，不向调用方泄露「client 不存在」与「secret 错误」的区别。
var ErrIntrospectCallerDenied = errors.New("handler: introspect caller denied")

// IntrospectCaller 是已认证的调用方（资源服务器）身份。
type IntrospectCaller struct {
	TenantID          string
	ClientID          string
	ResourceAudiences []string
}

// IntrospectAuthenticator 是 introspect 调用方身份的唯一认证 seam。
// 生产实现校验 OAuth confidential client 凭证；测试替身显式声明自己的策略。
type IntrospectAuthenticator interface {
	Authenticate(ctx context.Context, tenantID, clientID, secret string) (IntrospectCaller, error)
}

// ClientIntrospectAuthenticator 用注册表中的 confidential client 校验调用方。
// 复用 token 端点的同一份 Authenticate：不新开一套凭证语义。
type ClientIntrospectAuthenticator struct {
	Clients ClientReader
}

var _ IntrospectAuthenticator = (*ClientIntrospectAuthenticator)(nil)

func NewClientIntrospectAuthenticator(clients ClientReader) *ClientIntrospectAuthenticator {
	return &ClientIntrospectAuthenticator{Clients: clients}
}

func (a *ClientIntrospectAuthenticator) Authenticate(ctx context.Context, tenantID, clientID, secret string) (IntrospectCaller, error) {
	if a == nil || a.Clients == nil || tenantID == "" || clientID == "" || secret == "" {
		return IntrospectCaller{}, ErrIntrospectCallerDenied
	}
	client, err := a.Clients.GetByClientID(ctx, tenantID, clientID)
	if err != nil {
		if errors.Is(err, oidc.ErrClientNotFound) {
			return IntrospectCaller{}, ErrIntrospectCallerDenied
		}
		var apiErr *response.APIError
		if errors.As(err, &apiErr) {
			return IntrospectCaller{}, apiErr
		}
		return IntrospectCaller{}, response.NewAPIError(response.CodeStateUnavailable, "client store unavailable", nil)
	}
	if client == nil {
		return IntrospectCaller{}, ErrIntrospectCallerDenied
	}
	// public client / none 认证方法不能作为 introspect 调用方：
	// RFC 7662 要求对调用方做认证，否则任何持有 token 者可枚举权限面。
	if client.ClientType != "confidential" || client.TokenEndpointAuthMethod != "client_secret_basic" {
		return IntrospectCaller{}, ErrIntrospectCallerDenied
	}
	if err := client.Authenticate("client_secret_basic", secret); err != nil {
		return IntrospectCaller{}, ErrIntrospectCallerDenied
	}
	slog.Info("introspect caller authenticated", "tenant_id", tenantID, "client_id", clientID)
	return IntrospectCaller{
		TenantID: tenantID, ClientID: clientID,
		ResourceAudiences: append([]string(nil), client.ResourceAudiences...),
	}, nil
}

// StaticIntrospectAuthenticator 仅供测试显式注入：它接受任意凭证，按构造时
// 声明的登记范围作答。它不是生产降级路径，也不把「未登记」放宽成「全都能查」——
// 零值等于没有判定范围，与生产同一语义。
type StaticIntrospectAuthenticator struct {
	ResourceAudiences []string
}

var _ IntrospectAuthenticator = StaticIntrospectAuthenticator{}

func (a StaticIntrospectAuthenticator) Authenticate(_ context.Context, tenantID, clientID, _ string) (IntrospectCaller, error) {
	return IntrospectCaller{
		TenantID: tenantID, ClientID: clientID,
		ResourceAudiences: append([]string(nil), a.ResourceAudiences...),
	}, nil
}
