package usecase

import (
	"context"
	"os"
	"strings"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
)

// GormConfigReader 已废弃（deprecated）：仅为 captcha/public 路由与旧测试保留 ConfigReader 形状。
//
// 所有准入逻辑（地域 gate、version 对账、TTL、变更失效、fail-closed 错误映射）
// 已迁至 tenantadmission.Service。本类型只是薄封装：不含任何 gate/cache/降级分支，
// 也不可能被认证入口用来绕过准入决策。新代码请直接使用 tenantadmission.TenantAdmission。
type GormConfigReader struct {
	admission tenantadmission.TenantAdmission
}

// NewGormConfigReader 构造兼容封装。region 省略时读取 AUTH_REGION。
func NewGormConfigReader(store *db.Store, region ...string) *GormConfigReader {
	own := ""
	if len(region) > 0 {
		own = strings.ToLower(strings.TrimSpace(region[0]))
	}
	if own == "" {
		own = strings.ToLower(strings.TrimSpace(os.Getenv("AUTH_REGION")))
	}
	return &GormConfigReader{
		admission: tenantadmission.NewService(tenantadmission.NewGormTenantSource(store), own, 0),
	}
}

// GetConfig 返回已准入的租户配置；拒绝错误原样上抛。
func (r *GormConfigReader) GetConfig(ctx context.Context, tenantID string) (domain.TenantConfig, error) {
	adm, err := r.admission.Admit(ctx, tenantID)
	if err != nil {
		return domain.TenantConfig{}, err
	}
	return adm.Config(), nil
}

// CustomClaims 返回已准入配置派生的自定义声明。
func (r *GormConfigReader) CustomClaims(ctx context.Context, tenantID string) (map[string]string, error) {
	adm, err := r.admission.Admit(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return adm.CustomClaims(), nil
}

// Invalidate 委托给 tenantadmission.Service 的变更失效 seam。
func (r *GormConfigReader) Invalidate(tenantID string) { r.admission.Invalidate(tenantID) }

var _ ConfigReader = (*GormConfigReader)(nil)
