package rbac

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/casbin/casbin/v2/util"
)

// ABACPolicy 是基于属性的策略。Effect 为 allow / deny；deny 显式优先。
// Resource 支持 Casbin keyMatch2 模式（如 /api/v1/users/* 或 /api/v1/orgs/:id）。
// Conditions 为 JSON 条件树，见 Condition 注释。
type ABACPolicy struct {
	ID         string
	TenantID   string
	Name       string
	Effect     string
	Resource   string
	Action     string
	Conditions map[string]any
	Priority   int
	Enabled    bool
}

// ABACPolicyStore 是可选扩展：PolicyStore 同时实现它时，CheckWithAttributes 才会加载 ABAC 策略。
type ABACPolicyStore interface {
	LoadABACPolicies(ctx context.Context, tenantID string) ([]ABACPolicy, error)
}

// Condition 是 ABAC 条件树的节点。示例：
//
//	{"all":[
//	  {"attr":"user.department","op":"eq","value":"eng"},
//	  {"attr":"resource.owner_id","op":"eq","value":"${user.id}"},
//	  {"any":[{"attr":"user.level","op":"gte","value":3},{"attr":"env.emergency","op":"eq","value":true}]}
//	]}
//
// 支持 all / any / not 组合与 eq/ne/gt/gte/lt/lte/in/not_in/contains/starts_with/pr。
// value 中的 ${path} 会在求值时从属性字典替换（可引用 user.id 等内置属性）。
type Condition struct {
	All   []Condition    `json:"all,omitempty"`
	Any   []Condition    `json:"any,omitempty"`
	Not   *Condition     `json:"not,omitempty"`
	Attr  string         `json:"attr,omitempty"`
	Op    string         `json:"op,omitempty"`
	Value any            `json:"value,omitempty"`
	Extra map[string]any `json:"-"`
}

// compiledABACPolicy 是快照内已解码并校验过的 ABAC 策略，避免每次判定重复
// Marshal/Unmarshal 条件树。
type compiledABACPolicy struct {
	policy ABACPolicy
	cond   Condition
	empty  bool
}

func compileABACPolicy(policy ABACPolicy) (compiledABACPolicy, error) {
	if len(policy.Conditions) == 0 {
		return compiledABACPolicy{policy: policy, empty: true}, nil
	}
	cond, err := decodeCondition(policy.Conditions)
	if err != nil {
		return compiledABACPolicy{}, fmt.Errorf("rbac: invalid ABAC conditions on %s: %w", policy.ID, err)
	}
	return compiledABACPolicy{policy: policy, cond: cond, empty: cond.empty()}, nil
}

func (p compiledABACPolicy) matches(attrs map[string]any) (bool, error) {
	if p.empty {
		return true, nil // 无条件 = 对该资源/动作全量生效
	}
	return p.cond.match(attrs)
}

func decodeCondition(raw map[string]any) (Condition, error) {
	if raw == nil {
		return Condition{}, nil
	}
	if err := ValidateCondition(raw); err != nil {
		return Condition{}, err
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return Condition{}, err
	}
	var cond Condition
	if err := json.Unmarshal(data, &cond); err != nil {
		return Condition{}, err
	}
	cond.Extra = raw
	return cond, nil
}

// CheckWithAttributes 在 RBAC 结论之上叠加 ABAC：
//  1. 先做原来的组织维度 RBAC 判定；
//  2. 显式 deny 命中即拒绝（优先于任何 allow）；
//  3. RBAC 已放行则直接允许；
//  4. 否则任一 ABAC allow 命中即允许；默认拒绝。
func (e *Enforcer) CheckWithAttributes(ctx context.Context, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error) {
	snap, err := e.getSnapshot(ctx, tenantID)
	if err != nil {
		return false, err
	}
	return e.checkWithSnapshot(snap, tenantID, subject, orgID, resource, action, attrs)
}

func (e *Enforcer) checkWithSnapshot(snap *tenantSnapshot, tenantID, subject, orgID, resource, action string, attrs map[string]any) (bool, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	en, err := e.enforcerForSnapshot(snap, tenantID, orgID)
	if err != nil {
		return false, err
	}
	if sodDenied(snap, tenantID, subject, orgID) {
		return false, nil
	}
	rbacAllowed, err := en.Enforce(tenantID+":"+subject, resource, action)
	if err != nil {
		return false, err
	}
	if len(snap.abacPolicies) == 0 {
		return rbacAllowed, nil
	}

	resolved := make(map[string]any, len(attrs)+5)
	for key, value := range attrs {
		resolved[key] = value
	}
	// 内置属性以鉴权入参为准，避免调用方伪造 user.id / tenant.id。
	resolved["user.id"] = subject
	resolved["tenant.id"] = tenantID
	resolved["org.id"] = orgID
	resolved["request.resource"] = resource
	resolved["request.action"] = strings.ToLower(action)

	policies := make([]compiledABACPolicy, 0, len(snap.abacPolicies))
	for _, compiled := range snap.abacPolicies {
		policy := compiled.policy
		if policy.TenantID != "" && policy.TenantID != tenantID {
			continue
		}
		if policy.Action != "*" && !strings.EqualFold(policy.Action, action) {
			continue
		}
		if policy.Resource != "*" && !util.KeyMatch2(resource, policy.Resource) {
			continue
		}
		policies = append(policies, compiled)
	}
	// 高优先级先评估；同优先级按 ID 稳定排序。
	sort.SliceStable(policies, func(i, j int) bool {
		if policies[i].policy.Priority != policies[j].policy.Priority {
			return policies[i].policy.Priority > policies[j].policy.Priority
		}
		return policies[i].policy.ID < policies[j].policy.ID
	})

	for _, policy := range policies {
		if !strings.EqualFold(policy.policy.Effect, "deny") {
			continue
		}
		matched, err := policy.matches(resolved)
		if err != nil {
			return false, err
		}
		if matched {
			return false, nil
		}
	}
	if rbacAllowed {
		return true, nil
	}
	for _, policy := range policies {
		if !strings.EqualFold(policy.policy.Effect, "allow") {
			continue
		}
		matched, err := policy.matches(resolved)
		if err != nil {
			return false, err
		}
		if matched {
			return true, nil
		}
	}
	return false, nil
}

func (c Condition) match(attrs map[string]any) (bool, error) {
	if len(c.All) > 0 {
		for _, child := range c.All {
			ok, err := child.match(attrs)
			if err != nil || !ok {
				return false, err
			}
		}
		return true, nil
	}
	if len(c.Any) > 0 {
		for _, child := range c.Any {
			ok, err := child.match(attrs)
			if err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	}
	if c.Not != nil {
		ok, err := c.Not.match(attrs)
		return !ok, err
	}
	if c.Attr == "" {
		return false, fmt.Errorf("rbac: ABAC condition missing attr")
	}
	actual, exists := lookupAttr(attrs, c.Attr)
	if c.Op == "pr" {
		return exists && !isEmpty(actual), nil
	}
	if !exists {
		return false, nil
	}
	expected, ok := resolveValue(c.Value, attrs)
	if !ok {
		// 占位符引用的属性缺失时失败关闭：不能把缺失降级为空串，
		// 否则空属性与空期望会判等放行。
		return false, nil
	}
	return compare(actual, expected, strings.ToLower(c.Op))
}

func lookupAttr(attrs map[string]any, path string) (any, bool) {
	if value, ok := attrs[path]; ok {
		return value, true
	}
	parts := strings.Split(path, ".")
	var current any = attrs
	for i, part := range parts {
		switch node := current.(type) {
		case map[string]any:
			value, ok := node[part]
			if !ok {
				return nil, false
			}
			current = value
		case map[any]any:
			value, ok := node[part]
			if !ok {
				return nil, false
			}
			current = value
		default:
			return nil, false
		}
		if i == len(parts)-1 {
			return current, true
		}
	}
	return nil, false
}

// resolveValue 把 ${path} 占位符替换成运行时属性，支持比较 resource.owner_id 与 user.id。
// 返回值 ok=false 表示占位符（或嵌套占位符）引用的属性不存在；调用方必须失败关闭，
// 不得将缺失属性当作空串参与比较。
func resolveValue(raw any, attrs map[string]any) (any, bool) {
	switch value := raw.(type) {
	case string:
		if strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") {
			path := strings.TrimSuffix(strings.TrimPrefix(value, "${"), "}")
			resolved, ok := lookupAttr(attrs, path)
			if !ok || resolved == nil {
				return nil, false
			}
			return resolved, true
		}
		return value, true
	case []any:
		out := make([]any, 0, len(value))
		for _, item := range value {
			resolved, ok := resolveValue(item, attrs)
			if !ok {
				return nil, false
			}
			out = append(out, resolved)
		}
		return out, true
	case []string:
		out := make([]any, 0, len(value))
		for _, item := range value {
			resolved, ok := resolveValue(item, attrs)
			if !ok {
				return nil, false
			}
			out = append(out, resolved)
		}
		return out, true
	case map[string]any:
		out := make(map[string]any, len(value))
		for key, item := range value {
			resolved, ok := resolveValue(item, attrs)
			if !ok {
				return nil, false
			}
			out[key] = resolved
		}
		return out, true
	default:
		return raw, true
	}
}

// asAnySlice 接受 JSON 解码得到的 []any 与 Go 调用方直接传入的 []string。
func asAnySlice(value any) ([]any, bool) {
	switch v := value.(type) {
	case []any:
		return v, true
	case []string:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = item
		}
		return out, true
	default:
		return nil, false
	}
}

func compare(actual, expected any, op string) (bool, error) {
	switch op {
	case "eq", "ne":
		equal := valuesEqual(actual, expected)
		if op == "eq" {
			return equal, nil
		}
		return !equal, nil
	case "gt", "gte", "lt", "lte":
		cmp, err := compareOrdered(actual, expected)
		if err != nil {
			return false, err
		}
		switch op {
		case "gt":
			return cmp > 0, nil
		case "gte":
			return cmp >= 0, nil
		case "lt":
			return cmp < 0, nil
		default:
			return cmp <= 0, nil
		}
	case "in", "not_in":
		items, ok := asAnySlice(expected)
		if !ok {
			return false, fmt.Errorf("rbac: ABAC %s expects an array value", op)
		}
		found := false
		for _, item := range items {
			if valuesEqual(actual, item) {
				found = true
				break
			}
		}
		if op == "in" {
			return found, nil
		}
		return !found, nil
	case "contains":
		switch value := actual.(type) {
		case string:
			return strings.Contains(value, fmt.Sprint(expected)), nil
		default:
			items, ok := asAnySlice(value)
			if !ok {
				return false, nil
			}
			for _, item := range items {
				if valuesEqual(item, expected) {
					return true, nil
				}
			}
			return false, nil
		}
	case "starts_with":
		value, ok := actual.(string)
		return ok && strings.HasPrefix(value, fmt.Sprint(expected)), nil
	default:
		return false, fmt.Errorf("rbac: unsupported ABAC operator %q", op)
	}
}

func valuesEqual(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	// 两个字符串必须严格按字符串比较，不能解析成 float64：
	// 否则 "00123" 与 "123"、以及超过 2^53 的不同数字字符串 ID 会被误判相等。
	if _, ok := a.(string); ok {
		if _, ok := b.(string); ok {
			return false
		}
	}
	if na, ok := toFloat(a); ok {
		if nb, ok := toFloat(b); ok {
			return na == nb
		}
	}
	return false
}

func compareOrdered(a, b any) (int, error) {
	if na, ok := toFloat(a); ok {
		if nb, ok := toFloat(b); ok {
			switch {
			case na < nb:
				return -1, nil
			case na > nb:
				return 1, nil
			default:
				return 0, nil
			}
		}
	}
	sa, okA := a.(string)
	sb, okB := b.(string)
	if !okA || !okB {
		return 0, fmt.Errorf("rbac: ABAC ordered comparison needs numbers or strings")
	}
	return strings.Compare(sa, sb), nil
}

func toFloat(value any) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(v, 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func isEmpty(value any) bool {
	if value == nil {
		return true
	}
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v) == ""
	case []any:
		return len(v) == 0
	case []string:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	default:
		return false
	}
}

var supportedABACOps = map[string]bool{
	"eq": true, "ne": true, "gt": true, "gte": true, "lt": true, "lte": true,
	"in": true, "not_in": true, "contains": true, "starts_with": true, "pr": true,
}

// ValidateCondition 在保存时校验条件树，规则与 match/compare 的求值语义一致。
// 空对象表示「对该资源/动作无条件生效」；未知字段、组合混用、空组合与
// 不支持的操作符都在落库前拒绝，避免把错误推迟到鉴权阶段。
func ValidateCondition(raw map[string]any) error {
	if len(raw) == 0 {
		return nil
	}
	allowedKeys := map[string]bool{"all": true, "any": true, "not": true, "attr": true, "op": true, "value": true}
	for key := range raw {
		if !allowedKeys[key] {
			return fmt.Errorf("rbac: unknown ABAC condition field %q", key)
		}
	}
	combinators := 0
	for _, key := range []string{"all", "any"} {
		if _, ok := raw[key]; !ok {
			continue
		}
		children, ok := raw[key].([]any)
		if !ok || len(children) == 0 {
			return fmt.Errorf("rbac: ABAC %s must be a non-empty array", key)
		}
		for _, child := range children {
			node, ok := child.(map[string]any)
			if !ok {
				return fmt.Errorf("rbac: ABAC %s children must be objects", key)
			}
			if err := ValidateCondition(node); err != nil {
				return err
			}
		}
		combinators++
	}
	if nested, ok := raw["not"]; ok {
		node, ok := nested.(map[string]any)
		if !ok {
			return fmt.Errorf("rbac: ABAC not must be an object")
		}
		if err := ValidateCondition(node); err != nil {
			return err
		}
		combinators++
	}
	if combinators > 1 {
		return fmt.Errorf("rbac: ABAC condition cannot mix all/any/not")
	}
	if combinators > 0 {
		for _, key := range []string{"attr", "op", "value"} {
			if _, ok := raw[key]; ok {
				return fmt.Errorf("rbac: ABAC combinator cannot contain %s", key)
			}
		}
		return nil
	}

	attr, ok := raw["attr"].(string)
	if !ok || strings.TrimSpace(attr) == "" {
		return fmt.Errorf("rbac: ABAC condition missing attr")
	}
	op, ok := raw["op"].(string)
	if !ok || !supportedABACOps[strings.ToLower(op)] {
		return fmt.Errorf("rbac: ABAC condition has unsupported op")
	}
	value, hasValue := raw["value"]
	if strings.EqualFold(op, "pr") {
		return nil
	}
	if !hasValue || value == nil {
		return fmt.Errorf("rbac: ABAC condition missing value")
	}
	if strings.EqualFold(op, "in") || strings.EqualFold(op, "not_in") {
		if _, ok := asAnySlice(value); !ok {
			return fmt.Errorf("rbac: ABAC %s expects an array value", op)
		}
	}
	return nil
}

func (c Condition) empty() bool {
	return len(c.All) == 0 && len(c.Any) == 0 && c.Not == nil &&
		c.Attr == "" && c.Op == "" && c.Value == nil
}
