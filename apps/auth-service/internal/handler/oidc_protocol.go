package handler

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/httpsurface"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"net/http"
	"strings"
)

func protocolJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
func protocolFailure(err error) (status int, code, description string) {
	status, code, description = 400, "invalid_grant", "credential is invalid"
	var oauth *oidc.OAuthError
	var api *response.APIError
	switch {
	case errors.As(err, &oauth):
		status, code, description = oauth.Status, oauth.Code, oauth.Description
	case errors.As(err, &api):
		if api.HTTPStatus >= 500 {
			status, code, description = 503, "temporarily_unavailable", "authoritative state unavailable"
		} else {
			code, description = "access_denied", "identity is unavailable"
		}
	case errors.Is(err, oidc.ErrClientNotFound):
		code, description = "invalid_client", "client is unavailable"
		status = 401
	}
	return status, code, description
}

func protocolFail(w http.ResponseWriter, err error) {
	status, code, description := protocolFailure(err)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if status == 401 {
		w.Header().Set("WWW-Authenticate", "Basic realm=\"token\"")
	}
	protocolJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// authorizeFailure preserves OAuth JSON while navigating browsers to hosted UI.
func authorizeFailure(c *gin.Context, err error) {
	status, code, _ := protocolFailure(err)
	httpsurface.NavigationFailure(c, status, code, status == 429, func() { protocolFail(c.Writer, err) })
}

func protocolBearerError(w http.ResponseWriter, code string, status int) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer error=%q", code))
	protocolJSON(w, status, map[string]string{"error": code})
}

// protocolDPoPError 是 RFC 9449 §7.1 的拒绝形式：认证方案必须是 DPoP，
// 客户端收到后不会再拿同一个 Bearer token 重试。
func protocolDPoPError(w http.ResponseWriter, code string, status int) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("DPoP error=%q", code))
	protocolJSON(w, status, map[string]string{"error": code})
}

// requestAbsoluteURI 把服务端收到的（通常是相对的）请求 URL 还原成绝对 URI，
// 供资源端点比对 DPoP 的 htu。
func requestAbsoluteURI(req *http.Request) string {
	if req.URL.IsAbs() {
		return req.URL.String()
	}
	u := *req.URL
	u.Host = req.Host
	if u.Scheme == "" {
		u.Scheme = "https"
		if req.TLS == nil && (strings.HasPrefix(req.Host, "localhost") || strings.HasPrefix(req.Host, "127.0.0.1")) {
			u.Scheme = "http"
		}
	}
	return u.String()
}

// dpopProofError 是资源端点强制持有证明的唯一口径，返回空串表示放行。
//
// 规则与 introspect / authorize-check 一致：token 带 cnf.jkt 就必须出示匹配证明，
// 没有 cnf 的 token 带了证明同样拒绝。DPoP-bound token 绝不能被当作 Bearer 使用，
// 否则「绑定」只是签发侧的一句话，资源端拿不到任何持有者证据。
func (r *OIDCRouter) dpopProofError(c *gin.Context, claims oidc.TokenClaims, token string) string {
	proof := strings.TrimSpace(c.Request.Header.Get("DPoP"))
	if claims.CNFJKT == "" {
		if proof != "" {
			return "invalid_dpop_proof"
		}
		return ""
	}
	if proof == "" || r.dpopVerify == nil {
		return "invalid_dpop_proof"
	}
	p, err := r.dpopVerify.Verify(c.Request.Context(), proof, c.Request.Method, requestAbsoluteURI(c.Request), token)
	if err != nil || subtle.ConstantTimeCompare([]byte(claims.CNFJKT), []byte(p.JKT)) != 1 {
		return "invalid_dpop_proof"
	}
	return ""
}

func sliceContains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func (r *OIDCRouter) protocolLimit(scope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		fail := func(err error) {
			if strings.HasSuffix(c.FullPath(), "/oauth2/authorize") {
				authorizeFailure(c, err)
			} else {
				protocolFail(c.Writer, err)
			}
		}
		allowed, err := r.limiter.Allow(c.Request.Context(), scope, c.ClientIP())
		if err != nil {
			fail(response.NewAPIError(response.CodeStateUnavailable, "rate limiter unavailable", nil))
			c.Abort()
			return
		}
		if !allowed {
			fail(&oidc.OAuthError{Code: "temporarily_unavailable", Description: "rate limit exceeded", Status: 429})
			c.Abort()
			return
		}
		c.Next()
	}
}

// writeUserinfo 只把 identity.Resolve 的事实映射成 OIDC userinfo 响应。
// 租户绑定、准入与账号状态已由 identity 完成；这里只保留客户端绑定、scope
// 与资料投影这些协议专属检查。
func (r *OIDCRouter) writeUserinfo(c *gin.Context, resolved identity.Resolved) {
	w := c.Writer
	claims := resolved.Claims
	w.Header().Set("Cache-Control", "no-store")
	ctx := resolved.TenantCtx
	client, err := r.clients.GetByClientID(ctx, claims.TenantID, claims.ClientID)
	if err != nil {
		protocolFail(w, err)
		return
	}
	if client == nil || client.Check("authorization_code", claims.Scope, claims.Audience) != nil {
		protocolBearerError(w, "invalid_token", 401)
		return
	}
	scopes := strings.Fields(claims.Scope)
	if !sliceContains(scopes, "openid") {
		protocolBearerError(w, "insufficient_scope", 403)
		return
	}
	reader, ok := r.clients.(interface {
		Userinfo(context.Context, string, string) (*domain.User, error)
	})
	if !ok {
		protocolFail(w, response.NewAPIError(response.CodeStateUnavailable, "userinfo profile reader not configured", nil))
		return
	}
	user, err := reader.Userinfo(ctx, claims.TenantID, claims.Subject)
	if err != nil {
		if errors.Is(err, oidc.ErrTokenRevoked) {
			protocolBearerError(w, "invalid_token", 401)
		} else {
			protocolFail(w, err)
		}
		return
	}
	if user == nil || user.ID != claims.Subject || user.TenantID != claims.TenantID || !user.CanAuthenticate() {
		protocolBearerError(w, "invalid_token", 401)
		return
	}
	data := map[string]any{"sub": claims.Subject}
	if sliceContains(scopes, "profile") {
		data["name"] = user.DisplayName
		data["preferred_username"] = user.Username
		if user.AvatarURL != "" {
			data["picture"] = user.AvatarURL
		}
		if user.Locale != "" {
			data["locale"] = user.Locale
		}
	}
	// OIDC Core §5.1：email/phone scope 必须同时给出 verified 标志，
	// RP 才能判断标识是否可作为账号合并/找回依据。未验证时明确返回 false。
	if sliceContains(scopes, "email") {
		data["email_verified"] = user.EmailVerifiedAt != nil
		if user.Email != "" {
			data["email"] = user.Email
		}
	}
	if sliceContains(scopes, "phone") {
		data["phone_number_verified"] = user.PhoneVerifiedAt != nil
		if user.Phone != "" {
			data["phone_number"] = user.Phone
		}
	}
	protocolJSON(w, 200, data)
}
