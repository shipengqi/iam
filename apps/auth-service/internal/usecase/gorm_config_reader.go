package usecase

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
)

// GormConfigReader 从 tenants 表加载租户配置。
// 内置 L1 缓存（按 policy_version 失效），避免每次登录都查库。
type GormConfigReader struct {
	store  *db.Store
	region string // 当前部署集群所属地域（AUTH_REGION）
	mu     sync.RWMutex
	cache  map[string]cachedConfig
}

type cachedConfig struct {
	cfg     domain.TenantConfig
	version int64
	region  string
}

func NewGormConfigReader(store *db.Store, region ...string) *GormConfigReader {
	own := ""
	if len(region) > 0 {
		own = strings.ToLower(strings.TrimSpace(region[0]))
	}
	if own == "" {
		own = strings.ToLower(strings.TrimSpace(os.Getenv("AUTH_REGION")))
	}
	return &GormConfigReader{store: store, region: own, cache: map[string]cachedConfig{}}
}

// tenantAvailability 是配置读取唯一的 availability gate：所有读取路径
// （cache hit / 完整重载 / DB 降级 / 默认配置）都必须带着它读到的地域经过这里，
// 地域决策只在一处执行，新路径无法绕过。
func (r *GormConfigReader) tenantAvailability(cfg domain.TenantConfig, tenantRegion string) (domain.TenantConfig, error) {
	if r.region != "" && tenantRegion != "" && !strings.EqualFold(r.region, tenantRegion) {
		return domain.TenantConfig{}, response.NewAPIError(response.CodeForbidden, "tenant region mismatch", nil)
	}
	return cfg, nil
}

// load 是内部数据获取 adapter：只回答「读到了什么配置和它的地域」，
// 不做地域决策——那是 tenantAvailability 的职责。parseErr 携带配置 JSON 解析错误，
// 所有分支都返回 (cfg, region, parseErr)。
func (r *GormConfigReader) load(ctx context.Context, tenantID string) (domain.TenantConfig, string, error) {
	if tenantID == "" {
		return domain.DefaultTenantConfig(), "", nil
	}
	// 版本对账：每次轻量查询 policy_version，与 L1 缓存比对，不一致则重载。
	// 这样即使 MQ 失效消息丢失，策略变更也能在下次请求生效（见架构 §6.3）。
	sysCtx := domain.WithSystemCall(ctx)
	raw := r.store.Raw(sysCtx)

	r.mu.RLock()
	cached, ok := r.cache[tenantID]
	r.mu.RUnlock()
	if ok {
		var version int64
		err := raw.Model(&domain.Tenant{}).Where("id = ?", tenantID).
			Pluck("policy_version", &version).Error
		if err == nil && version == cached.version {
			return cached.cfg, cached.region, nil
		}
		// 版本变化或查询失败 → 走完整重载
	}

	var tenant domain.Tenant
	err := raw.Where("id = ? AND deleted_at IS NULL", tenantID).First(&tenant).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.DefaultTenantConfig(), "", nil
	}
	if err != nil {
		// DB 故障时降级：有缓存用缓存，否则用默认配置（认证核心可降级）。
		// 降级返回的地域随配置一起交给 gate，避免此分支绕过地域决策。
		if ok {
			return cached.cfg, cached.region, nil
		}
		return domain.DefaultTenantConfig(), "", nil
	}
	cfg, err := tenant.Config()
	if err != nil {
		return domain.DefaultTenantConfig(), tenant.Region, err
	}
	r.mu.Lock()
	r.cache[tenantID] = cachedConfig{cfg: cfg, version: tenant.PolicyVersion, region: tenant.Region}
	r.mu.Unlock()
	return cfg, tenant.Region, nil
}

func (r *GormConfigReader) GetConfig(ctx context.Context, tenantID string) (domain.TenantConfig, error) {
	cfg, region, parseErr := r.load(ctx, tenantID)
	// 地域决策先于配置解析错误：跨地域租户始终返回 403，与重构前顺序一致。
	gated, regionErr := r.tenantAvailability(cfg, region)
	if regionErr != nil {
		return domain.TenantConfig{}, regionErr
	}
	if parseErr != nil {
		return cfg, parseErr
	}
	return gated, nil
}

// CustomClaims 返回租户自定义声明，供 OIDC Flow 注入 token。
// 读取失败时由调用方降级，不阻断登录。
func (r *GormConfigReader) CustomClaims(ctx context.Context, tenantID string) (map[string]string, error) {
	cfg, err := r.GetConfig(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return cfg.Auth.CustomClaims, nil
}

// Invalidate 在收到 PolicyChanged MQ 事件时清除指定租户的 L1 缓存。
func (r *GormConfigReader) Invalidate(tenantID string) {
	r.mu.Lock()
	delete(r.cache, tenantID)
	r.mu.Unlock()
}

var _ ConfigReader = (*GormConfigReader)(nil)
