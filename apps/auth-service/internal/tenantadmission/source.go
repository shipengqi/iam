package tenantadmission

import (
	"context"
	"errors"
)

// ErrNotFound 表示该租户不存在（或未指定）。它是确定性的业务拒绝，不是系统故障；
// 新语义下不再映射为默认配置，而是映射为 TENANT_NOT_FOUND。
var ErrNotFound = errors.New("tenant not found")

// ConfigSource 是 deep module 内部的数据获取 port。
// 只回答「读到了什么」：配置 / 地域 / 版本；不做地域决策、不做失效。
// 两个真实 adapter：
//   - GormTenantSource（生产，DB 直读）
//   - MemoryTenantSource（测试/内存）
//
// 该 port 不出现在 TenantAdmission 外部 seam 中，认证入口看不到它。
type ConfigSource interface {
	// Load 完整读取配置 + 地域 + 版本。
	Load(ctx context.Context, tenantID string) (TenantSnapshot, error)
	// LoadVersion 只轻量查 policy_version，供缓存命中时对账，
	// 避免每次请求都解析 JSON（沿用原 gorm_config_reader.go 的性能优化）。
	LoadVersion(ctx context.Context, tenantID string) (int64, error)
}
