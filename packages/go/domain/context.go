// Package domain 定义租户、组织、用户、权限等核心领域实体。
// 本包不依赖任何数据库/缓存实现，供各服务与共享库复用。
package domain

import "context"

type contextKey string

const (
	keyTenantID          contextKey = "tenant_id"
	keyUserID            contextKey = "user_id"
	keyOrgID             contextKey = "org_id"
	keySystem            contextKey = "system_call"
	keyIdentityTenant    contextKey = "identity_tenant_id"
	keyPlatformAuthority contextKey = "platform_authority"
)

// WithTenant 将租户 ID 注入上下文。所有租户级数据访问都必须经由它。
func WithTenant(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, keyTenantID, tenantID)
}

// TenantIDFromContext 返回上下文中的租户 ID。
func TenantIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(keyTenantID).(string)
	return v, ok && v != ""
}

// WithUser / WithOrg 注入当前主体与组织范围，供 RBAC 与审计使用。
func WithUser(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, keyUserID, userID)
}

func UserIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(keyUserID).(string)
	return v, ok && v != ""
}

func WithOrg(ctx context.Context, orgID string) context.Context {
	return context.WithValue(ctx, keyOrgID, orgID)
}

func OrgIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(keyOrgID).(string)
	return v, ok && v != ""
}

// WithSystemCall 标记为平台级调用（如创建租户），可绕过租户过滤。
// 仅限受信任的内部代码使用，禁止由用户输入触发。
func WithSystemCall(ctx context.Context) context.Context {
	return context.WithValue(ctx, keySystem, true)
}

func IsSystemCall(ctx context.Context) bool {
	v, _ := ctx.Value(keySystem).(bool)
	return v
}

// Identity domain is retained when the approved repository target changes.
func WithIdentityTenant(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, keyIdentityTenant, tenantID)
}
func IdentityTenantIDFromContext(ctx context.Context) (string, bool) {
	v, ok := ctx.Value(keyIdentityTenant).(string)
	return v, ok && v != ""
}

// WithPlatformAuthority records that auth-service authoritatively verified an
// independent platform grant for this request's target tenant and route.
// Only trusted authentication middleware may set it; never from request headers.
func WithPlatformAuthority(ctx context.Context, granted bool) context.Context {
	return context.WithValue(ctx, keyPlatformAuthority, granted)
}

func HasPlatformAuthority(ctx context.Context) bool {
	v, _ := ctx.Value(keyPlatformAuthority).(bool)
	return v
}
