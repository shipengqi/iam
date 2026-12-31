package oauthauthorization

import (
	"net/url"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/apps/auth-service/internal/parstore"
	"github.com/iam-platform/iam/packages/go/domain"
)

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
func (r *Module) authorizeParams(q url.Values, pushed parstore.Record, requestURI, tenantID string,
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
