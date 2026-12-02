package handler

import (
	"context"
	"net/http"

	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// 两个别名让 handler 内部签名保持可读，同时只有 sessionissue/authtxn 能定义其语义。
type sessionTicket = sessionissue.Ticket
type authtxnBinding = authtxn.Binding

// authzBinding 是请求体中的可选授权请求条件（SSO 关闭时完成本次授权必需）。
// 它必须与服务端在 /authorize 已校验过的参数一致，浏览器无法借此改投其他客户端。
type authzBinding struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	ResponseType        string `json:"response_type,omitempty"`
	Scope               string `json:"scope,omitempty"`
	State               string `json:"state,omitempty"`
	Nonce               string `json:"nonce,omitempty"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	Resource            string `json:"resource,omitempty"`
}

// toBinding 返回 nil 表示请求没有携带授权绑定（非 SSO 关闭场景）。
// resource 缺省与 /authorize 一致（UserinfoAudience），否则两侧默认值不同会导致
// 合法的登录事务在授权时被判为「绑定不一致」。
func (b *authzBinding) toBinding() *authtxn.Binding {
	if b == nil || b.ClientID == "" || b.RedirectURI == "" || b.CodeChallenge == "" {
		return nil
	}
	resource := b.Resource
	if resource == "" {
		resource = oidc.UserinfoAudience
	}
	return &authtxn.Binding{
		ClientID: b.ClientID, RedirectURI: b.RedirectURI, ResponseType: b.ResponseType,
		Scope: b.Scope, State: b.State, Nonce: b.Nonce,
		CodeChallenge: b.CodeChallenge, CodeChallengeMethod: b.CodeChallengeMethod,
		Resource: resource,
	}
}

// loginDelivery 是一次登录交付的结果：会话 Cookie，或只服务本次授权的一次性事务。
type loginDelivery struct {
	UserID       string
	Done         sessionissue.Completion
	AuthorizeURL string
}

// deliverLogin 把已完成的认证交给 sessionissue 决定交付方式。
// 这是五个登录入口共用的唯一交付点：它们不再各自决定「建不建会话」。
func deliverLogin(ctx context.Context, iss *sessionissue.Issuer, tenantID string,
	subject authn.Context, bind *authtxn.Binding, issuer string, secure bool) (loginDelivery, error) {
	if iss == nil {
		return loginDelivery{}, response.NewAPIError(response.CodeStateUnavailable,
			"session issuance is not configured", nil)
	}
	ticket, err := iss.Admit(ctx, tenantID)
	if err != nil {
		return loginDelivery{}, err
	}
	done, err := iss.Complete(ctx, ticket, subject, bind, secure)
	if err != nil {
		return loginDelivery{}, err
	}
	out := loginDelivery{UserID: subject.UserID, Done: done}
	if done.Transaction != "" && bind != nil {
		out.AuthorizeURL = done.AuthorizeURL(issuer, ticket.TenantID(), *bind)
	}
	return out, nil
}

// writeLoginDelivery 写响应：会话模式下发 Cookie，事务模式返回可继续授权的 URL。
// extra 携带调用方语义字段（如 verified/confirmed），不覆盖交付本身的事实。
func writeLoginDelivery(w http.ResponseWriter, d loginDelivery, extra map[string]any) {
	d.Done.Write(w)
	data := map[string]any{"user_id": d.UserID}
	if d.Done.Session != nil {
		data["expires_at"] = d.Done.Session.Session.ExpiresAt
	}
	if d.AuthorizeURL != "" {
		// 前端据此跳转；不返回事务 token 本身，避免它进入普通日志或本地存储。
		data["authorization_url"] = d.AuthorizeURL
		data["expires_in"] = int(authtxn.TTL.Seconds())
	}
	for k, v := range extra {
		data[k] = v
	}
	response.OK(w, data)
}
