package handler

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// endSession 实现 OIDC RP-Initiated Logout（§5.1）：
//   - id_token_hint 验签后确定 tenant/user（不接受未验签的 X-User-ID）；
//   - client_id 校验 post_logout_redirect_uri 与该客户端注册 RedirectURI 同源，防开放重定向；
//   - 撤销该用户全部凭据 + 清 SSO Cookie，再 302 回客户端。
//
// Back-Channel Logout（通知所有 RP）尚未实现——需客户端注册表新增
// back_channel_logout_uri 与会话跟踪，见 AUDIT-GAPS P2-1 剩余项。
func (r *OIDCRouter) endSession(c *gin.Context) {
	w, req := c.Writer, c.Request
	hint := firstNonEmpty(c.Query("id_token_hint"), c.PostForm("id_token_hint"))
	if hint == "" {
		response.Fail(w, response.NewAPIError(response.CodeValidation, "id_token_hint is required", nil))
		return
	}
	clientID := firstNonEmpty(c.Query("client_id"), c.PostForm("client_id"))
	claims, err := r.keys.VerifyIDToken(req.Context(), hint, clientID)
	if err != nil || claims.Subject == "" || claims.TenantID == "" {
		response.Fail(w, response.NewAPIError(response.CodeUnauthorized, "invalid id_token_hint", nil))
		return
	}

	redirect := firstNonEmpty(c.Query("post_logout_redirect_uri"), c.PostForm("post_logout_redirect_uri"))
	if redirect != "" {
		if clientID == "" || r.clients == nil || !sameOriginRedirect(req.Context(), redirect, clientID, claims.TenantID, r) {
			response.Fail(w, response.NewAPIError(response.CodeValidation,
				"post_logout_redirect_uri must match registered client origin", nil))
			return
		}
	}

	rev := r.subjectRevocation()
	if rev == nil {
		response.Fail(w, response.NewAPIError(response.CodeStateUnavailable, "credential revocation not configured", nil))
		return
	}
	// RP-Initiated Logout 默认只关闭本次可信登录会话；没有会话标识时
	// 精确撤销 hint 中的 Token，绝不按 UserID 全局下线。
	scope := platformcred.Scope{
		TenantID: claims.TenantID, UserID: claims.Subject,
		SessionID: claims.SessionID, JTI: claims.JTI, Reason: platformcred.ReasonLogout,
	}
	if claims.SessionID != "" {
		scope.Target = platformcred.TargetSession
	} else if claims.JTI != "" {
		scope.Target = platformcred.TargetToken
		scope.SessionID = ""
	} else {
		response.Fail(w, response.NewAPIError(response.CodeValidation,
			"id_token_hint lacks a scoped logout target", nil))
		return
	}
	if err := rev.Revoke(req.Context(), scope); err != nil {
		response.Fail(w, err)
		return
	}
	sessionissue.Clear(w, req.TLS != nil)
	if redirect != "" {
		http.Redirect(w, req, redirect, http.StatusFound)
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

// sameOriginRedirect 只允许重定向到已注册客户端 RedirectURI 的相同 scheme+host。
// 这防止攻击者用任意 post_logout_redirect_uri 做开放重定向。
func sameOriginRedirect(ctx context.Context, redirect, clientID, tenantID string, r *OIDCRouter) bool {
	client, err := r.clients.GetByClientID(ctx, tenantID, clientID)
	if err != nil || client == nil || client.RedirectURI == "" {
		return false
	}
	a, errA := url.Parse(redirect)
	b, errB := url.Parse(client.RedirectURI)
	if errA != nil || errB != nil || a.Scheme == "" || b.Scheme == "" {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}
