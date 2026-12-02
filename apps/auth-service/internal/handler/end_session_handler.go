package handler

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// endSession 实现 OIDC RP-Initiated Logout（§5）：
//   - id_token_hint 验签后确定 tenant/user/sid；client_id/client_hint 只能作为
//     客户端选择提示，必须与被验证的 ID Token audience 一致；
//   - post_logout_redirect_uri 与该客户端登记集合精确匹配，state 原样 URL 编码回传；
//   - 默认只关闭本次可信会话或该 Token，绝不按 UserID 全局下线；
//   - 本地权威撤销完成后才通知已登记的 Back-Channel RP。
func (r *OIDCRouter) endSession(c *gin.Context) {
	w, req := c.Writer, c.Request
	ctx := req.Context()
	hint := firstNonEmpty(c.Query("id_token_hint"), c.PostForm("id_token_hint"))
	clientID := firstNonEmpty(c.Query("client_id"), c.PostForm("client_id"))
	clientHint := firstNonEmpty(c.Query("client_hint"), c.PostForm("client_hint"))
	redirect := firstNonEmpty(c.Query("post_logout_redirect_uri"), c.PostForm("post_logout_redirect_uri"))
	state := firstNonEmpty(c.Query("state"), c.PostForm("state"))

	var claims oidc.TokenClaims
	var client *oidc.Client
	var err error
	if hint != "" {
		// 解析未验签的客户端提示只是为了选择验证入口；任何值都不能成为授权事实。
		candidate := firstNonEmpty(clientID, clientHint, hintClientID(hint))
		if candidate == "" {
			response.Fail(w, response.NewAPIError(response.CodeValidation, "client_id or client_hint is required", nil))
			return
		}
		if (clientID != "" && clientID != candidate) || (clientHint != "" && clientHint != candidate) {
			response.Fail(w, response.NewAPIError(response.CodeUnauthorized, "conflicting client hint", nil))
			return
		}
		claims, err = r.keys.VerifyIDToken(ctx, hint, candidate)
		if err != nil || claims.Subject == "" || claims.TenantID == "" {
			response.Fail(w, response.NewAPIError(response.CodeUnauthorized, "invalid id_token_hint", nil))
			return
		}
		client, err = r.logoutClient(ctx, claims.TenantID, candidate)
		if err != nil {
			response.Fail(w, err)
			return
		}
	} else {
		// 标准允许无 hint，但此时 client_id 是必需参数，且必须有当前可信会话。
		if clientID == "" || clientHint != "" {
			response.Fail(w, response.NewAPIError(response.CodeValidation, "client_id and a current session are required", nil))
			return
		}
		if r.sessions == nil {
			response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "SSO session store is not configured", nil))
			return
		}
		cookie, cookieErr := req.Cookie(sessionissue.CookieName)
		if cookieErr != nil || cookie.Value == "" {
			response.Fail(w, response.NewAPIError(response.CodeValidation, "id_token_hint or current SSO session is required", nil))
			return
		}
		// 先解析客户端以得到可信身份域，再按该域读取会话。
		tenantID := r.surface.TenantID(req)
		if tenantID == "" {
			response.Fail(w, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID is required without id_token_hint", nil))
			return
		}
		client, err = r.logoutClient(ctx, tenantID, clientID)
		if err != nil {
			response.Fail(w, err)
			return
		}
		session, sErr := r.sessions.Get(ctx, tenantID, cookie.Value)
		if errors.Is(sErr, sso.ErrNoSession) || sErr == nil && session == nil {
			response.Fail(w, response.NewAPIError(response.CodeValidation, "current SSO session is no longer valid", nil))
			return
		}
		if sErr != nil {
			response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "session state unavailable", nil))
			return
		}
		claims = oidc.TokenClaims{TenantID: tenantID, Subject: session.UserID, SessionID: session.ID,
			CredentialVersion: session.CredentialVersion}
	}

	if redirect != "" {
		if client == nil || !exactLogoutRedirect(client, redirect) {
			response.Fail(w, response.NewAPIError(response.CodeValidation,
				"post_logout_redirect_uri must exactly match a registered client URI", nil))
			return
		}
		if u, parseErr := url.Parse(redirect); parseErr != nil || u.Fragment != "" {
			response.Fail(w, response.NewAPIError(response.CodeValidation, "invalid post_logout_redirect_uri", nil))
			return
		}
	}

	rev := r.subjectRevocation()
	if rev == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "credential revocation not configured", nil))
		return
	}
	scope := platformcred.Scope{
		TenantID: claims.TenantID, UserID: claims.Subject,
		SessionID: claims.SessionID, JTI: claims.JTI, Reason: platformcred.ReasonLogout,
	}
	switch {
	case claims.SessionID != "":
		scope.Target = platformcred.TargetSession
	case claims.JTI != "":
		scope.Target = platformcred.TargetToken
		scope.SessionID = ""
	default:
		response.Fail(w, response.NewAPIError(response.CodeValidation,
			"id_token_hint lacks a scoped logout target", nil))
		return
	}
	if err := rev.Revoke(ctx, scope); err != nil {
		response.Fail(w, err)
		return
	}
	if scope.Target == platformcred.TargetSession {
		r.notifySessionLogout(ctx, scope.TenantID, scope.UserID, scope.SessionID, client)
	}
	// 只清除真正被关闭的那个会话的 Cookie；其他设备的 Cookie 不能被顺带清掉。
	if cookie, cookieErr := req.Cookie(sessionissue.CookieName); cookieErr == nil &&
		cookie.Value != "" && cookie.Value == scope.SessionID {
		sessionissue.Clear(w, r.surface.CookieSecure(req))
	}
	if redirect != "" {
		target, err := appendLogoutState(redirect, state)
		if err != nil {
			response.Fail(w, response.NewAPIError(response.CodeValidation, "invalid post_logout_redirect_uri", nil))
			return
		}
		http.Redirect(w, req, target, http.StatusFound)
		return
	}
	response.OK(w, map[string]string{"message": "logged out"})
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// logoutClient 把客户端选择限制在已登记且启用的应用；身份域来自已验证 hint，
// 不接受请求头里的 client 覆盖。
func (r *OIDCRouter) logoutClient(ctx context.Context, tenantID, clientID string) (*oidc.Client, error) {
	if clientID == "" || r.clients == nil {
		return nil, response.NewAPIError(response.CodeValidation, "client is not registered", nil)
	}
	client, err := r.clients.GetByClientID(ctx, tenantID, clientID)
	if err != nil || client == nil || client.TenantID != tenantID || client.Status != "active" {
		return nil, response.NewAPIError(response.CodeValidation, "client is not registered", nil)
	}
	return client, nil
}

// exactLogoutRedirect 使用登记集合做完整字符串匹配，而非同源宽松匹配。
func exactLogoutRedirect(client *oidc.Client, redirect string) bool {
	for _, registered := range client.PostLogoutRedirectURIs {
		if registered == redirect {
			return true
		}
	}
	return false
}

func appendLogoutState(redirect, state string) (string, error) {
	u, err := url.Parse(redirect)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid redirect")
	}
	if state != "" {
		q := u.Query()
		q.Set("state", state) // url.Values.Encode 保留特殊字符的完整往返
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}

// hintClientID 只读取未验签的 JWT 中的 client_id/aud 作为验证入口提示。
// 返回值随后必须经过 VerifyIDToken 与登记策略校验才能参与任何决策。
func hintClientID(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var payload struct {
		ClientID string   `json:"client_id"`
		Audience []string `json:"aud"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return ""
	}
	if payload.ClientID != "" {
		return payload.ClientID
	}
	if len(payload.Audience) > 0 {
		return payload.Audience[0]
	}
	return ""
}
