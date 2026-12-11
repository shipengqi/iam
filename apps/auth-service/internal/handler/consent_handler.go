package handler

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// consentDecisionInput 是托管同意页提交的决定。token 是一次性授权事务，
// scopes 必须是原请求 scope 的超集（用户只能同意，不能扩大授权面）。
type consentDecisionInput struct {
	Token    string `json:"token"`
	Approved bool   `json:"approved"`
	Scopes   string `json:"scopes"`
}

// consentDecision 消费一次性事务、写入授权记录，再完成与 /authorize 相同的签码。
func (r *OIDCRouter) consentDecision(c *gin.Context) {
	var in consentDecisionInput
	if err := r.surface.DecodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if strings.TrimSpace(in.Token) == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "token is required", nil))
		return
	}
	// 先从事务中取回绑定，构造完整 authReq 后交给 takeTransaction 做逐项比对。
	// Take 是原子的：同一 token 不能用于两次授权。
	txn, err := r.sessionIss.Transactions().Take(c.Request.Context(), in.Token)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	authReq := oidc.AuthRequest{
		ClientID: txn.Binding.ClientID, RedirectURI: txn.Binding.RedirectURI,
		ResponseType: txn.Binding.ResponseType, Scope: txn.Binding.Scope,
		State: txn.Binding.State, Nonce: txn.Binding.Nonce,
		CodeChallenge: txn.Binding.CodeChallenge, CodeChallengeMethod: txn.Binding.CodeChallengeMethod,
		Resource: txn.Binding.Resource, TenantID: txn.Subject.TenantID,
	}
	redirectError := func(err error) {
		var oauth *oidc.OAuthError
		if errors.As(err, &oauth) && oauth.Status < 500 {
			target, _ := oidc.CallbackURL(authReq.RedirectURI, url.Values{
				"error": {oauth.Code}, "error_description": {oauth.Description}, "state": {authReq.State},
			})
			http.Redirect(c.Writer, c.Request, target, http.StatusFound)
			return
		}
		response.Fail(c.Writer, err)
	}
	if !in.Approved {
		target, _ := oidc.CallbackURL(authReq.RedirectURI, url.Values{
			"error": {"access_denied"}, "state": {authReq.State},
		})
		http.Redirect(c.Writer, c.Request, target, http.StatusFound)
		return
	}
	// 用户勾选的 scope 必须覆盖原请求；不能借同意页扩大授权范围。
	granted := map[string]bool{}
	for _, s := range strings.Fields(in.Scopes) {
		granted[s] = true
	}
	for _, s := range strings.Fields(authReq.Scope) {
		if !granted[s] {
			redirectError(oidc.ProtocolError("invalid_scope", "requested scope was not consented"))
			return
		}
	}
	if err := r.consents.Grant(c.Request.Context(), txn.Subject.TenantID, txn.Subject.UserID,
		authReq.ClientID, authReq.Scope); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	// 会话句柄从 Cookie 对应的会话解析：sid 会随 token 发给 RP，不能是 Cookie 口令。
	sessionHandle, apiErr := r.sessionHandleForCookie(c.Request, authReq.TenantID)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	r.completeAuthorization(c.Request.Context(), c.Writer, c.Request, authReq, txn.Subject, sessionHandle, redirectError)
}

// sessionHandleForCookie 把请求携带的 iam_sso Cookie 解析成公开会话句柄。
// 没有 Cookie 视为「本次授权不绑定会话」（空句柄）；存储故障必须 503，
// 否则会静默签出没有 sid 的 token，登出时无法按会话撤销。
func (r *OIDCRouter) sessionHandleForCookie(req *http.Request, tenantID string) (string, *response.APIError) {
	cookie, err := req.Cookie(sessionissue.CookieName)
	if err != nil || cookie.Value == "" {
		return "", nil
	}
	sess, err := r.sessions.Get(req.Context(), tenantID, cookie.Value)
	if errors.Is(err, sso.ErrNoSession) {
		return "", nil
	}
	if err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable,
			"SSO session store is temporarily unavailable", nil)
	}
	return sess.Handle, nil
}

// resolveSelf 从 Bearer token 解析当前用户，供「已授权应用」自助端点使用。
func (r *OIDCRouter) resolveSelf(c *gin.Context) (identity.Resolved, bool) {
	header := c.Request.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") {
		response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized, "bearer token required", nil))
		return identity.Resolved{}, false
	}
	resolved, reason, _ := r.identity.Resolve(c.Request.Context(), strings.TrimPrefix(header, "Bearer "), c.Param("tenantID"))
	if reason != "" {
		code := response.CodeUnauthorized
		if reason == identity.ReasonStateUnavailable {
			code = response.CodeStateUnavailable
		}
		response.Fail(c.Writer, response.NewAPIError(code, "identity unavailable", nil))
		return identity.Resolved{}, false
	}
	return resolved, true
}

// listGrants 返回当前用户已授权且未撤销的应用列表。
func (r *OIDCRouter) listGrants(c *gin.Context) {
	resolved, ok := r.resolveSelf(c)
	if !ok {
		return
	}
	grants, err := r.consents.List(c.Request.Context(), resolved.Claims.TenantID, resolved.Claims.Subject)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"grants": grants})
}

// revokeGrant 撤销一个已授权应用；凭据门禁在下一次校验时即拒绝该 client 的 token。
func (r *OIDCRouter) revokeGrant(c *gin.Context) {
	resolved, ok := r.resolveSelf(c)
	if !ok {
		return
	}
	var in struct {
		ClientID string `json:"client_id"`
	}
	if err := r.surface.DecodeJSON(c.Request, &in); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if strings.TrimSpace(in.ClientID) == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "client_id is required", nil))
		return
	}
	if err := r.consents.Revoke(c.Request.Context(), resolved.Claims.TenantID, resolved.Claims.Subject, in.ClientID); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"revoked": true})
}
