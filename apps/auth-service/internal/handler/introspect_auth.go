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

// ClientIntrospectAuthenticator 用注册表中的 confidential client 校验调用方，
// 委托给唯一的 oidc.ClientAuthenticator，不再维护平行查找与反枚举分支。
type ClientIntrospectAuthenticator struct {
	Clients ClientReader
}

var _ IntrospectAuthenticator = (*ClientIntrospectAuthenticator)(nil)

func NewClientIntrospectAuthenticator(clients ClientReader) *ClientIntrospectAuthenticator {
	return &ClientIntrospectAuthenticator{Clients: clients}
}

func (a *ClientIntrospectAuthenticator) Authenticate(ctx context.Context, tenantID, clientID, secret string) (IntrospectCaller, error) {
	if a == nil || a.Clients == nil {
		return IntrospectCaller{}, ErrIntrospectCallerDenied
	}
	client, err := oidc.NewClientAuthenticator(a.Clients).Authenticate(
		ctx, tenantID, clientID, "client_secret_basic", secret,
		oidc.ClientAuthPolicy{ConfidentialOnly: true},
	)
	if err != nil {
		if errors.Is(err, oidc.ErrClientAuthFailed) {
			return IntrospectCaller{}, ErrIntrospectCallerDenied
		}
		var apiErr *response.APIError
		if errors.As(err, &apiErr) {
			return IntrospectCaller{}, apiErr
		}
		return IntrospectCaller{}, response.NewAPIError(response.CodeStateUnavailable, "client store unavailable", nil)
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
