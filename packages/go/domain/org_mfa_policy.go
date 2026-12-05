package domain

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// 组织级 MFA 因子标识。与 authn 的方法名解耦：这里只描述「允许哪类因子」，
// 不描述本次认证事实（后者由 authn.Method* 表达）。
const (
	OrgMFAFactorTOTP     = "totp"
	OrgMFAFactorWebAuthn = "webauthn"
)

// OrgMFAPolicy 是组织级的 MFA 加强要求。
//
// 精确组织生效、不沿 ParentID/Path 继承：成员同时属于多个组织时，
// 任一组织 RequireMFA 即要求 MFA，允许因子取各组织的交集（fail-closed）。
// 组织策略只能加强、不能降低租户或平台的最低要求。
type OrgMFAPolicy struct {
	RequireMFA     bool     `json:"require_mfa"`
	AllowedFactors []string `json:"allowed_factors,omitempty"`
}

// DefaultOrgMFAPolicy 返回不加强的基线：所有因子都允许。
func DefaultOrgMFAPolicy() OrgMFAPolicy {
	return OrgMFAPolicy{
		RequireMFA:     false,
		AllowedFactors: []string{OrgMFAFactorTOTP, OrgMFAFactorWebAuthn},
	}
}

// NormalizeOrgMFAPolicy 把待写入 orgs.mfa_policy 列的 Go 零值转成合法 JSON。
// PostgreSQL 的 jsonb 列拒绝空串（22P02）；领域上空串与 {} 同义，都表示未配置。
// 所有写路径必须先经过它，读路径的 ParseOrgMFAPolicy 已兼容两种形态。
func NormalizeOrgMFAPolicy(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "{}"
	}
	return raw
}

// ParseOrgMFAPolicy 解析 orgs.mfa_policy 列。空值与 {} 都表示「未配置」，
// 一律回到默认基线，避免旧组织因缺列而无法登录。
func ParseOrgMFAPolicy(raw string) (OrgMFAPolicy, error) {
	p := DefaultOrgMFAPolicy()
	s := strings.TrimSpace(raw)
	if s == "" || s == "{}" || s == "null" {
		return p, nil
	}
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		return OrgMFAPolicy{}, fmt.Errorf("parse org_mfa_policy: %w", err)
	}
	return p.WithDefaults(), nil
}

// WithDefaults 归一化零值与未知因子：空白名单按基线补齐，未知值丢弃。
// 写路径与读路径都必须经过它；幂等。
func (p OrgMFAPolicy) WithDefaults() OrgMFAPolicy {
	d := DefaultOrgMFAPolicy()
	clean := make([]string, 0, len(p.AllowedFactors))
	seen := make(map[string]bool, len(p.AllowedFactors))
	for _, f := range p.AllowedFactors {
		if (f == OrgMFAFactorTOTP || f == OrgMFAFactorWebAuthn) && !seen[f] {
			seen[f] = true
			clean = append(clean, f)
		}
	}
	if len(clean) == 0 {
		clean = d.AllowedFactors
	}
	sort.Strings(clean)
	p.AllowedFactors = clean
	return p
}

// Validate 拒绝空名单与未知因子；名单为空会让被策略命中的用户无法完成认证。
func (p OrgMFAPolicy) Validate() error {
	if len(p.AllowedFactors) == 0 {
		return fmt.Errorf("allowed_factors must not be empty")
	}
	for _, f := range p.AllowedFactors {
		if f != OrgMFAFactorTOTP && f != OrgMFAFactorWebAuthn {
			return fmt.Errorf("allowed_factors contains unsupported value %q", f)
		}
	}
	return nil
}

// ToJSON 序列化为 orgs.mfa_policy 列。
func (p OrgMFAPolicy) ToJSON() (string, error) {
	p = p.WithDefaults()
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Allows 报告该策略是否允许指定因子。
func (p OrgMFAPolicy) Allows(factor string) bool {
	for _, f := range p.AllowedFactors {
		if f == factor {
			return true
		}
	}
	return false
}

// IntersectAllowedFactors 返回两份名单的交集。空交集是配置冲突：
// 调用方必须 fail-closed，不能把它解释成「没有限制」。
func IntersectAllowedFactors(a, b []string) []string {
	setA := make(map[string]bool, len(a))
	for _, f := range a {
		setA[f] = true
	}
	out := make([]string, 0, len(b))
	seen := make(map[string]bool, len(b))
	for _, f := range b {
		if setA[f] && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	sort.Strings(out)
	return out
}
