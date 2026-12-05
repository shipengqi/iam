package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/gin-gonic/gin"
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
func protocolFail(w http.ResponseWriter, err error) {
	status, code, description := 400, "invalid_grant", "credential is invalid"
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
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if status == 401 {
		w.Header().Set("WWW-Authenticate", "Basic realm=\"token\"")
	}
	protocolJSON(w, status, map[string]string{"error": code, "error_description": description})
}
func protocolBearerError(w http.ResponseWriter, code string, status int) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer error=%q", code))
	protocolJSON(w, status, map[string]string{"error": code})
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
		allowed, err := r.limiter.Allow(c.Request.Context(), scope, c.ClientIP())
		if err != nil {
			protocolFail(c.Writer, response.NewAPIError(response.CodeStateUnavailable, "rate limiter unavailable", nil))
			c.Abort()
			return
		}
		if !allowed {
			protocolFail(c.Writer, &oidc.OAuthError{Code: "temporarily_unavailable", Description: "rate limit exceeded", Status: 429})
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
