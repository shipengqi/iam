package domain

import "reflect"

// TenantColumn 声明 tenants 表的一列可变字段。
// Policy=true 表示该列承载权威策略：变化必须递增 tenants.policy_version，
// 让认证侧的版本对账立即重载，而不是等 TTL 到期。
//
// 这里不在实体上散落列名字符串，也不让调用方自己列举字段：
// 写路径的列集合与版本递增判据都从这一份声明派生。
type TenantColumn struct {
	Name   string
	Value  func(Tenant) any
	Policy bool
}

// tenantColumns 是租户可变列的唯一声明。
// 刻意缺席的是身份列（id / code / kind）、系统列（policy_version / created_at /
// deleted_at）与非持久字段（branding）；它们不参与 Update，也不改变策略。
// 新增租户列必须在域层显式归类：测试用例会比对实体字段集合，漏声明会失败。
var tenantColumns = []TenantColumn{
	{Name: "name", Value: func(t Tenant) any { return t.Name }},
	{Name: "status", Value: func(t Tenant) any { return t.Status }, Policy: true},
	{Name: "domain", Value: func(t Tenant) any { return t.Domain }},
	{Name: "region", Value: func(t Tenant) any { return t.Region }, Policy: true},
	{Name: "storage_mode", Value: func(t Tenant) any { return t.StorageMode }},
	{Name: "auth_policy", Value: func(t Tenant) any { return t.AuthPolicy }, Policy: true},
	{Name: "password_policy", Value: func(t Tenant) any { return t.PasswordPolicy }, Policy: true},
	{Name: "login_policy", Value: func(t Tenant) any { return t.LoginPolicy }, Policy: true},
	{Name: "updated_at", Value: func(t Tenant) any { return t.UpdatedAt }},
}

// TenantColumns 返回可变列声明的副本，供漂移测试与运维核对使用。
func TenantColumns() []TenantColumn {
	return append([]TenantColumn(nil), tenantColumns...)
}

// TenantPolicyChanged 判断新旧租户是否有任何策略承载列发生变化。
// 仓储的 UoW 版本递增、租户模块的测试替身跨同一个判据，
// 不再各自硬编码列名列表。
func TenantPolicyChanged(old, next Tenant) bool {
	for _, column := range tenantColumns {
		if column.Policy && !reflect.DeepEqual(column.Value(old), column.Value(next)) {
			return true
		}
	}
	return false
}

// MutableColumns 返回 Update 允许写入的列集合。
// 新增声明列自动进入写语句；身份列和版本列没有入口。
func (t Tenant) MutableColumns() map[string]any {
	columns := make(map[string]any, len(tenantColumns))
	for _, column := range tenantColumns {
		columns[column.Name] = column.Value(t)
	}
	return columns
}
