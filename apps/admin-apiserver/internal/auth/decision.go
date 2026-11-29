package auth

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// Decision 是 auth-service 单跳 Authorize 的结果，随 request context 下传，
// 供下游授权编排读取——一跳合并后 admin 不再逐请求发第二次 gRPC。
type Decision struct {
	Allowed  bool
	TenantID string
	Subject  string
	OrgID    string
	Resource string
	Action   string
}

type ctxDecisionKey struct{}

// WithDecision 把判定结果注入 request context（仅用于单请求生命周期）。
func WithDecision(ctx context.Context, d Decision) context.Context {
	return context.WithValue(ctx, ctxDecisionKey{}, d)
}

// DecisionFromContext 取回判定结果。未注入时 ok=false，调用方须 fail-closed。
func DecisionFromContext(ctx context.Context) (Decision, bool) {
	d, ok := ctx.Value(ctxDecisionKey{}).(Decision)
	return d, ok
}

// ContextChecker 实现 AttributeChecker：不下发 RPC，只读 middleware 在同一请求
// 内注入的 Authorize 结果。它校验判定请求与当前请求参数一致，防止串用。
type ContextChecker struct{}

func NewContextChecker() *ContextChecker { return &ContextChecker{} }

var _ AttributeChecker = (*ContextChecker)(nil)

func (c *ContextChecker) CheckWithAttributes(ctx context.Context, tenantID, subject, orgID,
	resource, action string, _ map[string]any) (bool, error) {
	d, ok := DecisionFromContext(ctx)
	if !ok {
		return false, fmt.Errorf("context checker: decision missing from request context")
	}
	if d.TenantID != tenantID || d.Subject != subject || d.OrgID != orgID ||
		d.Resource != resource || d.Action != strings.ToLower(action) {
		return false, fmt.Errorf("context checker: decision request mismatch")
	}
	return d.Allowed, nil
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
