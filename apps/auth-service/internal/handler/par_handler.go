package handler

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/packages/go/domain"
)

// par 实现 RFC 9126 Pushed Authorization Requests。
//
// 存在的理由：authorize 的 GET query 会落进访问日志、浏览器历史与 Referer，
// 且长度受 URL 限制；把参数改成「服务端先收、客户端只拿引用」同时解决
// 泄漏面与长度上限。校验前移也意味着未注册的 scope / redirect_uri /
// grant_type 在用户看到登录页之前就被拒绝。
//
// 这里不做租户准入（Admit）：PAR 只保存参数、不签发任何凭据，准入在
// authorize 与 token 两处仍是唯一关口。重复一次准入只会多一个故障点，
// 不会改变任何签发结果。
func (r *OIDCRouter) par(c *gin.Context) {
	w, req := c.Writer, c.Request
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := req.ParseForm(); err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", "invalid form"))
		return
	}
	form := req.PostForm
	for key, values := range form {
		if len(values) != 1 {
			protocolFail(w, oidc.ProtocolError("invalid_request", "duplicate "+key))
			return
		}
	}
	tenantID := c.Param("tenantID")
	if tenantID == "" {
		tenantID = strings.TrimSpace(form.Get("tenant_id"))
	}
	if tenantID == "" {
		tenantID = r.surface.TenantID(req)
	}
	if tenantID == "" {
		protocolFail(w, oidc.ProtocolError("invalid_request", "tenant_id is required"))
		return
	}
	clientID, method, secret, err := parClientAuthentication(req, form)
	if err != nil {
		protocolFail(w, err)
		return
	}
	client, err := r.clients.GetByClientID(req.Context(), tenantID, clientID)
	if err != nil || client == nil {
		// 未知客户端与密码错误返回同一个错误：PAR 不提供客户端枚举面。
		protocolFail(w, &oidc.OAuthError{Code: "invalid_client",
			Description: "client authentication failed", Status: http.StatusUnauthorized})
		return
	}
	// 调用方认证与 authorize 完全同源：PAR 不是匿名投递箱。
	if err := client.Authenticate(method, secret); err != nil {
		protocolFail(w, err)
		return
	}
	authReq := oidc.AuthRequest{
		ClientID: clientID, RedirectURI: form.Get("redirect_uri"),
		ResponseType: form.Get("response_type"), Scope: form.Get("scope"),
		State: form.Get("state"), Nonce: form.Get("nonce"),
		CodeChallenge:       form.Get("code_challenge"),
		CodeChallengeMethod: form.Get("code_challenge_method"),
		Resource:            form.Get("resource"), TenantID: tenantID,
	}
	if !client.AllowsRedirect(authReq.RedirectURI) {
		protocolFail(w, oidc.ProtocolError("invalid_request", "redirect_uri is not registered"))
		return
	}
	if authReq.Resource == "" {
		authReq.Resource = oidc.UserinfoAudience
		form.Set("resource", authReq.Resource)
	}
	// 授权参数在这里完成全部校验，authorize 阶段不再重复判断：
	// 注册范围、grant、audience、PKCE 格式任何一项不合法都提前失败。
	if err := client.Check("authorization_code", authReq.Scope, authReq.Resource); err != nil {
		protocolFail(w, err)
		return
	}
	if !sliceContains(strings.Fields(authReq.Scope), "openid") {
		protocolFail(w, oidc.ProtocolError("invalid_scope", "openid scope is required"))
		return
	}
	if err := authReq.Validate(); err != nil {
		protocolFail(w, oidc.ProtocolError("invalid_request", err.Error()))
		return
	}
	requestURI, err := r.pushed.Push(req.Context(), parstore.Record{
		TenantID: tenantID, ClientID: clientID, Params: form,
	})
	if err != nil {
		protocolFail(w, err)
		return
	}
	protocolJSON(w, http.StatusCreated, map[string]any{
		"request_uri": requestURI,
		"expires_in":  int(parstore.TTL.Seconds()),
	})
}

// parClientAuthentication 从 Basic 认证或表单 client_id 解析调用方。
// public 客户端按 client_id 认证（method=none），与 token 端点一致：
// 不接受 client_secret_post，避免 secret 落进表单日志。
func parClientAuthentication(req *http.Request, form url.Values) (clientID, method, secret string, err error) {
	if form.Has("client_secret") || form.Has("assertion") {
		return "", "", "", oidc.ProtocolError("invalid_request", "only client_secret_basic is supported")
	}
	clientID, method = form.Get("client_id"), "none"
	if req.Header.Get("Authorization") == "" {
		if clientID == "" {
			return "", "", "", oidc.ProtocolError("invalid_request", "client_id is required")
		}
		return clientID, method, "", nil
	}
	id, password, ok := req.BasicAuth()
	if !ok {
		return "", "", "", &oidc.OAuthError{Code: "invalid_client",
			Description: "client authentication failed", Status: http.StatusUnauthorized}
	}
	id, err = url.QueryUnescape(id)
	if err != nil {
		return "", "", "", oidc.ProtocolError("invalid_request", "invalid client encoding")
	}
	secret, err = url.QueryUnescape(password)
	if err != nil {
		return "", "", "", oidc.ProtocolError("invalid_request", "invalid client encoding")
	}
	if clientID != "" && clientID != id {
		return "", "", "", oidc.ProtocolError("invalid_request", "conflicting client_id")
	}
	return id, "client_secret_basic", secret, nil
}

// authorizeParams 决定这次 authorize 的参数来源。
//
// 三种来源，信任级别不同：
//  1. request_uri：PAR 已把参数交给服务端校验并一次性保存（调用方已在此前
//     消费记录），authorize 只按引用取回；
//  2. 裸参数 + txn：txn 是服务端在认证后签发的一次性事务，随后由
//     takeTransaction 逐项比对——参数仍不可由调用方自由改写；
//  3. 裸参数（无 request_uri、无 txn）：只有租户显式关闭 PAR 强制时才允许。
//
// 租户开关为 true（默认）时第 3 种直接拒绝，这就是 FAPI 2.0 的
// "no bare authorization request" 要求。
func (r *OIDCRouter) authorizeParams(q url.Values, pushed parstore.Record, requestURI, tenantID string,
	policy domain.AuthPolicy) (url.Values, error) {
	if requestURI == "" {
		if policy.PARRequired() && strings.TrimSpace(q.Get("txn")) == "" {
			return nil, oidc.ProtocolError("invalid_request",
				"authorization requests must be pushed to the par endpoint (request_uri is required)")
		}
		return q, nil
	}
	if pushed.TenantID != tenantID {
		return nil, oidc.ProtocolError("invalid_request", "request_uri belongs to another identity domain")
	}
	if clientID := strings.TrimSpace(q.Get("client_id")); clientID != "" && clientID != pushed.ClientID {
		return nil, oidc.ProtocolError("invalid_request", "client_id does not match request_uri")
	}
	// 只有 PAR 记录里的参数参与授权；请求上多带的参数一律不生效（否则
	// 调用方可以在 request_uri 之外夹带 scope / redirect_uri 覆盖记录）。
	params := url.Values{}
	for key, values := range pushed.Params {
		params[key] = append([]string(nil), values...)
	}
	params.Set("client_id", pushed.ClientID)
	// tenant_id 与 txn 不是授权参数，而是本次请求的定位/凭据参数，保留原值。
	if tenant := strings.TrimSpace(q.Get("tenant_id")); tenant != "" {
		params.Set("tenant_id", tenant)
	}
	if txn := strings.TrimSpace(q.Get("txn")); txn != "" {
		params.Set("txn", txn)
	}
	return params, nil
}
