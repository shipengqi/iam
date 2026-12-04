// Package tenantbranding 只公开已发布的租户品牌事实，供邮件渲染使用。
// 草稿与未发布版本不会进入这里；读取失败回落到与公开端点一致的缺省品牌。
package tenantbranding

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/mail"
)

// Brand 是邮件渲染需要的品牌投影；Locales 只用于语言优先级，不进入 HTML。
type Brand struct {
	mail.Brand
	Locales []string
}

// Reader 是小接口：恢复模块只问「这个租户当前已发布的品牌是什么」。
type Reader interface {
	Get(ctx context.Context, tenantID string) Brand
}

// GormReader 从租户内隔离的 tenant_brandings 表读取已发布版本。
type GormReader struct {
	store *db.Store
}

func NewGormReader(store *db.Store) *GormReader { return &GormReader{store: store} }

func (r *GormReader) Get(ctx context.Context, tenantID string) Brand {
	fallback := Brand{Brand: mail.DefaultBrand()}
	if r == nil || r.store == nil || strings.TrimSpace(tenantID) == "" {
		return fallback
	}
	tenantCtx := domain.WithTenant(ctx, tenantID)
	spec, err := db.TenantOf(tenantCtx, "tenant_brandings")
	if err != nil {
		return fallback
	}
	handle, err := r.store.Query(tenantCtx, spec)
	if err != nil {
		return fallback
	}
	var row domain.TenantBranding
	if err := handle.Where("published_at IS NOT NULL").Order("version DESC").First(&row).Error; err != nil {
		return fallback
	}
	if strings.TrimSpace(row.ConfigJSON) == "" {
		return fallback
	}
	var published struct {
		ProductName      string   `json:"productName"`
		OrganizationName string   `json:"organizationName"`
		PrimaryColor     string   `json:"primaryColor"`
		Copyright        string   `json:"copyright"`
		Locale           []string `json:"locale"`
	}
	if err := json.Unmarshal([]byte(row.ConfigJSON), &published); err != nil {
		return fallback
	}
	if published.ProductName != "" {
		fallback.ProductName = published.ProductName
	}
	if published.OrganizationName != "" {
		fallback.OrganizationName = published.OrganizationName
	}
	if published.PrimaryColor != "" {
		fallback.PrimaryColor = published.PrimaryColor
	}
	if published.Copyright != "" {
		fallback.Copyright = published.Copyright
	}
	fallback.Locales = published.Locale
	return fallback
}

// StaticReader 供测试与无数据库装配使用；传入的必须是已发布品牌。
type StaticReader struct{ Brand Brand }

func (s StaticReader) Get(context.Context, string) Brand { return s.Brand }

var _ Reader = (*GormReader)(nil)
var _ Reader = StaticReader{}
