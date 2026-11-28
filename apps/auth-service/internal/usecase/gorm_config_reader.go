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

// checkRegion 拒绝在其他地域的集群中读取该租户配置（数据驻留约束）。
func (r *GormConfigReader) checkRegion(tenantRegion string) error {
	if r.region == "" || tenantRegion == "" || strings.EqualFold(r.region, tenantRegion) {
		return nil
	}
	return response.NewAPIError(response.CodeForbidden, "tenant region mismatch", nil)
}

func (r *GormConfigReader) GetConfig(ctx context.Context, tenantID string) (domain.TenantConfig, error) {
	if tenantID == "" {
		return domain.DefaultTenantConfig(), nil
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
			if err := r.checkRegion(cached.region); err != nil {
				return domain.TenantConfig{}, err
			}
			return cached.cfg, nil
		}
		// 版本变化或查询失败 → 走完整重载
	}

	var tenant domain.Tenant
	err := raw.Where("id = ? AND deleted_at IS NULL", tenantID).First(&tenant).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return domain.DefaultTenantConfig(), nil
	}
	if err != nil {
		// DB 故障时降级：有缓存用缓存，否则用默认配置（认证核心可降级）
		if ok {
			return cached.cfg, nil
		}
		return domain.DefaultTenantConfig(), nil
	}
	if err := r.checkRegion(tenant.Region); err != nil {
		return domain.TenantConfig{}, err
	}
	cfg, err := tenant.Config()
	if err != nil {
		return domain.DefaultTenantConfig(), err
	}
	r.mu.Lock()
	r.cache[tenantID] = cachedConfig{cfg: cfg, version: tenant.PolicyVersion, region: tenant.Region}
	r.mu.Unlock()
	return cfg, nil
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
