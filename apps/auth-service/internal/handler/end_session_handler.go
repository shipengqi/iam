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
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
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
	// cookieSessionHandle 是本次请求 Cookie 指向的会话句柄，用于判断「要不要清这个
	// 浏览器的 Cookie」。必须在撤销前解析：撤销后会话已删除，再查只能得到不存在。
	cookieSessionHandle := ""
	if hint != "" {
		// 解析未验签的客户端提示只是为了选择验证入口；任何值都不能成为授权事实。
		candidate := firstNonEmpty(clientID, clientHint, hintClientID(hint))
		if candidate == "" {
			httpsurface.Fail(c, response.NewAPIError(response.CodeValidation, "client_id or client_hint is required", nil))
			return
		}
		if (clientID != "" && clientID != candidate) || (clientHint != "" && clientHint != candidate) {
			httpsurface.Fail(c, response.NewAPIError(response.CodeUnauthorized, "conflicting client hint", nil))
			return
		}
		claims, err = r.keys.VerifyIDTokenHint(ctx, hint, candidate)
		if err != nil || claims.Subject == "" || claims.TenantID == "" {
			httpsurface.Fail(c, response.NewAPIError(response.CodeUnauthorized, "invalid id_token_hint", nil))
			return
		}
		client, err = r.logoutClient(ctx, claims.TenantID, candidate)
		if err != nil {
			httpsurface.Fail(c, err)
			return
		}
	} else {
		// 标准允许无 hint，但此时 client_id 是必需参数，且必须有当前可信会话。
		if clientID == "" || clientHint != "" {
			httpsurface.Fail(c, response.NewAPIError(response.CodeValidation, "client_id and a current session are required", nil))
			return
		}
		cookie, cookieErr := req.Cookie(sessionissue.CookieName)
		if cookieErr != nil || cookie.Value == "" {
			httpsurface.Fail(c, response.NewAPIError(response.CodeValidation, "id_token_hint or current SSO session is required", nil))
			return
		}
		// 先解析客户端以得到可信身份域，再按该域读取会话。
		tenantID := r.surface.TenantID(req)
		if tenantID == "" {
			httpsurface.Fail(c, response.NewAPIError(response.CodeTenantMissing, "X-Tenant-ID is required without id_token_hint", nil))
			return
		}
		client, err = r.logoutClient(ctx, tenantID, clientID)
		if err != nil {
			httpsurface.Fail(c, err)
			return
		}
		session, sErr := r.coordinator.Session(ctx, tenantID, cookie.Value)
		if errors.Is(sErr, sso.ErrNoSession) || sErr == nil && session == nil {
			httpsurface.Fail(c, response.NewAPIError(response.CodeValidation, "current SSO session is no longer valid", nil))
			return
		}
		if sErr != nil {
			httpsurface.Fail(c, response.NewAPIError(response.CodeStateUnavailable, "session state unavailable", nil))
			return
		}
		claims = oidc.TokenClaims{TenantID: tenantID, Subject: session.UserID, SessionID: session.Handle,
			CredentialVersion: session.CredentialVersion}
		cookieSessionHandle = session.Handle
	}

	// 有 id_token_hint 时身份域来自已验证 token，Cookie 是否属于同一会话要单独判定。
	if hint != "" {
		if cookie, cookieErr := req.Cookie(sessionissue.CookieName); cookieErr == nil && cookie.Value != "" {
			if sess, sErr := r.coordinator.Session(ctx, claims.TenantID, cookie.Value); sErr == nil && sess != nil {
				cookieSessionHandle = sess.Handle
			}
		}
	}

	if redirect != "" {
		if client == nil || !exactLogoutRedirect(client, redirect) {
			httpsurface.Fail(c, response.NewAPIError(response.CodeValidation,
				"post_logout_redirect_uri must exactly match a registered client URI", nil))
			return
		}
		if u, parseErr := url.Parse(redirect); parseErr != nil || u.Fragment != "" {
			httpsurface.Fail(c, response.NewAPIError(response.CodeValidation, "invalid post_logout_redirect_uri", nil))
			return
		}
	}

	flow := r.logout()
	scope, err := flow.Resolve(logoutEvidence{
		TenantID: claims.TenantID, UserID: claims.Subject,
		SessionID: claims.SessionID, JTI: claims.JTI,
		Trust: TrustSession,
	})
	if err != nil {
		httpsurface.Fail(c, err)
		return
	}
	// RP-Initiated Logout 只关闭同一个会话：本地撤销成功后才通知 RP，
	// 并且只在该 Cookie 确实指向被撤销会话时才清除它。
	if err := flow.Execute(ctx, w, req, scope, client, clearCookieOnlyIfMatches, cookieSessionHandle); err != nil {
		httpsurface.Fail(c, err)
		return
	}
	if redirect != "" {
		target, err := appendLogoutState(redirect, state)
		if err != nil {
			httpsurface.Fail(c, response.NewAPIError(response.CodeValidation, "invalid post_logout_redirect_uri", nil))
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
	if clientID == "" {
		return nil, response.NewAPIError(response.CodeValidation, "client is not registered", nil)
	}
	client, err := r.clients.GetByClientID(ctx, tenantID, clientID)
	if (oidc.ClientEligibility{
		Client: client, LookupErr: err, TargetTenant: tenantID,
	}).Decide() != oidc.ClientEligible {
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
