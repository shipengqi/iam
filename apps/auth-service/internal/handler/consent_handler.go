package handler

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/authn"
	"github.com/iam-platform/iam/apps/auth-service/internal/authtxn"
	"github.com/iam-platform/iam/apps/auth-service/internal/credentialgate"
	"github.com/iam-platform/iam/apps/auth-service/internal/identity"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/sessionissue"
	"github.com/iam-platform/iam/apps/auth-service/internal/sso"
	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// consentDecisionInput 是托管同意页提交的决定。token 是一次性授权事务，
// scopes 必须是原请求 scope 的超集（用户只能同意，不能扩大授权面）。
type consentDecisionInput struct {
	Token    string `json:"token"`
	Approved bool   `json:"approved"`
	Scopes   string `json:"scopes"`
}

// consentChallenge 只读返回一次性授权事务对应的应用信息与权限范围，供托管同意页展示。
// 它不消费事务，但校验租户准入与（若存在）当前浏览器 SSO 会话归属。
func (r *OIDCRouter) consentChallenge(c *gin.Context) {
	token := strings.TrimSpace(c.Query("token"))
	if token == "" {
		response.Fail(c.Writer, response.NewAPIError(response.CodeValidation, "token is required", nil))
		return
	}
	if r.sessionIss == nil || r.sessionIss.Transactions() == nil {
		response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
			"authorization transaction store is not configured", nil))
		return
	}
	txn, err := r.sessionIss.Transactions().Inspect(c.Request.Context(), token)
	if err != nil {
		if errors.Is(err, authtxn.ErrInvalidTransaction) {
			response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized,
				"authorization transaction is invalid or expired", nil))
			return
		}
		response.Fail(c.Writer, err)
		return
	}
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
		domain.WithTenant(c.Request.Context(), txn.Subject.TenantID)))
	if _, err := r.surface.Admit(ctx, txn.Subject.TenantID); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	if _, apiErr := r.sessionHandleForCookie(ctx, c.Request, txn.Subject); apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	clientName := txn.Binding.ClientID
	if r.clients != nil {
		client, err := r.clients.GetByClientID(ctx, txn.Subject.TenantID, txn.Binding.ClientID)
		if err != nil && !errors.Is(err, oidc.ErrClientNotFound) {
			response.Fail(c.Writer, response.NewAPIError(response.CodeStateUnavailable,
				"client metadata temporarily unavailable", nil))
			return
		}
		if client != nil && strings.TrimSpace(client.Name) != "" {
			clientName = client.Name
		}
	}
	scopes := make([]map[string]string, 0)
	for _, s := range strings.Fields(txn.Binding.Scope) {
		scopes = append(scopes, map[string]string{"code": s})
	}
	response.OK(c.Writer, map[string]any{
		"token":       token,
		"client_id":   txn.Binding.ClientID,
		"client_name": clientName,
		"resource":    txn.Binding.Resource,
		"scopes":      scopes,
	})
}

func consentWantsJSON(req *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(req.URL.Query().Get("format")), "json") {
		return true
	}
	return strings.Contains(strings.ToLower(req.Header.Get("Accept")), "application/json")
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
		// 事务缺失/过期/已消费是「这次授权不再有效」，属于认证失败（401）；
		// 直接上抛会让 response.Fail 把它折叠成 500，调用方无法区分故障与失效。
		if errors.Is(err, authtxn.ErrInvalidTransaction) {
			response.Fail(c.Writer, response.NewAPIError(response.CodeUnauthorized,
				"authorization transaction is invalid or expired", nil))
			return
		}
		response.Fail(c.Writer, err)
		return
	}
	// 租户事实来自事务绑定而不是请求（本端点不挂 tenantMiddleware），因此准入
	// 必须在这里显式完成：写 grant 是持久副作用，不能等到 Flow.Authorize 才
	// 发现租户已停用/删除，否则一次被拒绝的授权会留下永久同意记录。
	// 请求级 memo 让随后的会话读取、Grant 与 Flow.Authorize 共用同一次权威查询。
	ctx := credentialgate.WithMemo(tenantadmission.WithRequestMemo(
		domain.WithTenant(c.Request.Context(), txn.Subject.TenantID)))
	if _, err := r.surface.Admit(ctx, txn.Subject.TenantID); err != nil {
		response.Fail(c.Writer, err) // 403 停用/跨区、404 不存在、503 无法确认，均不降级
		return
	}
	authReq := oidc.AuthRequest{
		ClientID: txn.Binding.ClientID, RedirectURI: txn.Binding.RedirectURI,
		ResponseType: txn.Binding.ResponseType, Scope: txn.Binding.Scope,
		State: txn.Binding.State, Nonce: txn.Binding.Nonce,
		CodeChallenge: txn.Binding.CodeChallenge, CodeChallengeMethod: txn.Binding.CodeChallengeMethod,
		Resource: txn.Binding.Resource, TenantID: txn.Subject.TenantID,
	}
	wantsJSON := consentWantsJSON(c.Request)
	deliver := func(target string) {
		if wantsJSON {
			response.OK(c.Writer, map[string]any{"redirect_url": target})
			return
		}
		http.Redirect(c.Writer, c.Request, target, http.StatusFound)
	}
	redirectError := func(err error) {
		var oauth *oidc.OAuthError
		if errors.As(err, &oauth) && oauth.Status < 500 {
			target, _ := oidc.CallbackURL(authReq.RedirectURI, url.Values{
				"error": {oauth.Code}, "error_description": {oauth.Description}, "state": {authReq.State},
			})
			deliver(target)
			return
		}
		response.Fail(c.Writer, err)
	}
	if !in.Approved {
		target, _ := oidc.CallbackURL(authReq.RedirectURI, url.Values{
			"error": {"access_denied"}, "state": {authReq.State},
		})
		deliver(target)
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
	// 会话句柄从 Cookie 对应的会话解析：sid 会随 token 发给 RP，不能是 Cookie 口令。
	// 解析先于写 grant：Cookie 不属于本次事务主体时直接拒绝，不留任何副作用。
	sessionHandle, apiErr := r.sessionHandleForCookie(ctx, c.Request, txn.Subject)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return
	}
	if err := r.consents.Grant(ctx, txn.Subject.TenantID, txn.Subject.UserID,
		authReq.ClientID, authReq.Scope); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	r.completeAuthorization(ctx, c.Writer, c.Request, authReq, txn.Subject, sessionHandle, redirectError, deliver)
}

// sessionHandleForCookie 把请求携带的 iam_sso Cookie 解析成公开会话句柄。
// 没有 Cookie 视为「本次授权不绑定会话」（空句柄）；存储故障必须 503，
// 否则会静默签出没有 sid 的 token，登出时无法按会话撤销。
//
// Cookie 对应的会话必须与本次事务的主体同租户同用户：否则会把别人的会话句柄
// 写进本次 token，让该 token 的撤销/登出跟着另一个用户的会话走。主体不一致
// 说明浏览器里的登录态已被替换，按「未认证」拒绝，不能退化成「无会话」。
func (r *OIDCRouter) sessionHandleForCookie(ctx context.Context, req *http.Request,
	subject authn.Context) (string, *response.APIError) {
	cookie, err := req.Cookie(sessionissue.CookieName)
	if err != nil || cookie.Value == "" {
		return "", nil
	}
	sess, err := r.sessions.Get(ctx, subject.TenantID, cookie.Value)
	if errors.Is(err, sso.ErrNoSession) {
		return "", nil
	}
	if err != nil {
		return "", response.NewAPIError(response.CodeStateUnavailable,
			"SSO session store is temporarily unavailable", nil)
	}
	if sess == nil || sess.TenantID != subject.TenantID || sess.UserID != subject.UserID {
		return "", response.NewAPIError(response.CodeUnauthorized,
			"SSO session does not belong to this authorization", nil)
	}
	return sess.Handle, nil
}

// resolveSelf 支持 Bearer token 与 SSO Cookie 两种可信身份来源，
// 使托管页 /account（SSO Cookie）与外部 RP（Bearer）共用同一组自助授权端点。
func (r *OIDCRouter) resolveSelf(c *gin.Context) (tenantID, userID string, ok bool) {
	header := c.Request.Header.Get("Authorization")
	if strings.HasPrefix(header, "Bearer ") {
		resolved, reason, _ := r.identity.Resolve(c.Request.Context(), strings.TrimPrefix(header, "Bearer "), c.Param("tenantID"))
		if reason != "" {
			code := response.CodeUnauthorized
			if reason == identity.ReasonStateUnavailable {
				code = response.CodeStateUnavailable
			}
			response.Fail(c.Writer, response.NewAPIError(code, "identity unavailable", nil))
			return "", "", false
		}
		return resolved.Claims.TenantID, resolved.Claims.Subject, true
	}
	subject, apiErr := r.subject.Resolve(c.Request, SubjectSessionOnly)
	if apiErr != nil {
		response.Fail(c.Writer, apiErr)
		return "", "", false
	}
	return subject.TenantID, subject.UserID, true
}

// listGrants 返回当前用户已授权且未撤销的应用列表。
func (r *OIDCRouter) listGrants(c *gin.Context) {
	tenantID, userID, ok := r.resolveSelf(c)
	if !ok {
		return
	}
	ctx := domain.WithTenant(c.Request.Context(), tenantID)
	grants, err := r.consents.List(ctx, tenantID, userID)
	if err != nil {
		response.Fail(c.Writer, err)
		return
	}
	out := make([]map[string]any, 0, len(grants))
	for _, g := range grants {
		clientName := g.ClientID
		if r.clients != nil {
			if cl, err := r.clients.GetByClientID(ctx, tenantID, g.ClientID); err == nil && cl != nil && strings.TrimSpace(cl.Name) != "" {
				clientName = cl.Name
			}
		}
		out = append(out, map[string]any{
			"id":          g.ID,
			"client_id":   g.ClientID,
			"client_name": clientName,
			"scopes":      strings.Fields(g.Scopes),
			"granted_at":  g.GrantedAt,
		})
	}
	response.OK(c.Writer, map[string]any{"grants": out})
}

// revokeGrant 撤销一个已授权应用；凭据门禁在下一次校验时即拒绝该 client 的 token。
func (r *OIDCRouter) revokeGrant(c *gin.Context) {
	tenantID, userID, ok := r.resolveSelf(c)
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
	ctx := domain.WithTenant(c.Request.Context(), tenantID)
	if err := r.consents.Revoke(ctx, tenantID, userID, in.ClientID); err != nil {
		response.Fail(c.Writer, err)
		return
	}
	response.OK(c.Writer, map[string]any{"revoked": true})
}
