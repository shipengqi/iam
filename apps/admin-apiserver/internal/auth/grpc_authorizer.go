package auth

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	authpb "github.com/iam-platform/iam/packages/go/proto"
)

// GRPCAuthorizer 把资源鉴权判定委托给 auth-service 的 Authorize RPC。
// 它是 AttributeChecker 的远程实现：与本地 rbac.Enforcer 同接口，
// 因此 RequireABACPermission 的编排逻辑一行不改。
//
// 身份不从入参 subject 取（调用方可能伪造），而是把已验签 token 交给
// auth-service，由它从 token 解析 subject/tenant 再做判定。
type GRPCAuthorizer struct {
	client  authpb.AuthServiceClient
	timeout time.Duration
}

func NewGRPCAuthorizer(client authpb.AuthServiceClient) *GRPCAuthorizer {
	return &GRPCAuthorizer{client: client, timeout: 2 * time.Second}
}

var _ AttributeChecker = (*GRPCAuthorizer)(nil)

func (g *GRPCAuthorizer) CheckWithAttributes(ctx context.Context, tenantID, subject, orgID,
	resource, action string, attrs map[string]any) (bool, error) {
	if g == nil || g.client == nil {
		return false, fmt.Errorf("grpc authorizer: client not configured")
	}
	token := TokenFromContext(ctx)
	if token == "" {
		return false, fmt.Errorf("grpc authorizer: token missing from context")
	}
	wireAttrs := flattenAttrs(attrs)
	req := &authpb.AuthorizeRequest{
		Token: token, TenantId: tenantID, Resource: resource,
		Action: strings.ToLower(action), OrgId: orgID, Attrs: wireAttrs,
	}
	callCtx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	resp, err := g.client.Authorize(callCtx, req)
	if err != nil {
		return false, err
	}
	if resp.GetErrorCode() != "" {
		return false, fmt.Errorf("grpc authorizer: denied with code %s", resp.GetErrorCode())
	}
	return resp.GetAllowed(), nil
}

// flattenAttrs 把 ABAC 属性打平为 proto 的 map<string,string>。
// 嵌套 map 用点号路径（headers.authorization）；非标量跳过。
func flattenAttrs(attrs map[string]any) map[string]string {
	out := map[string]string{}
	for key, value := range attrs {
		switch v := value.(type) {
		case string:
			out[key] = v
		case bool:
			out[key] = strconv.FormatBool(v)
		case float64:
			out[key] = strconv.FormatFloat(v, 'f', -1, 64)
		case int:
			out[key] = strconv.Itoa(v)
		case nil:
			continue
		case map[string]any:
			for subKey, subValue := range v {
				if s, ok := subValue.(string); ok {
					out[key+"."+subKey] = s
				}
			}
		}
	}
	return out
}
