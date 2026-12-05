package tenantbranding

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// Reader 是小接口：调用方只问「这个租户当前已发布的品牌是什么」。
// 没有已发布品牌返回 Default，读不到可信状态则返回错误——DB 故障不能被
// 当成「租户没配品牌」，否则恢复邮件会带着错误品牌发出去。
type Reader interface {
	Published(ctx context.Context, tenantID string) (Config, error)
}

// GormReader 是唯一触碰 tenant_brandings 已发布列的读取点：
// 行谓词、版本选择、wire 解码与错误语义都收在这里。
type GormReader struct {
	query db.QueryPort
}

// NewGormReader 接受 db.QueryPort：生产注入 *db.Store，测试注入同接口替身，
// 两种装配走同一条读取规则。
func NewGormReader(port db.QueryPort) *GormReader { return &GormReader{query: port} }

func (r *GormReader) Published(ctx context.Context, tenantID string) (Config, error) {
	if r == nil || r.query == nil {
		return Config{}, errors.New("tenantbranding: reader is not configured")
	}
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		return Config{}, errors.New("tenantbranding: tenant id is required")
	}
	tenantCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return Config{}, fmt.Errorf("tenantbranding: bind tenant: %w", err)
	}
	spec, err := db.TenantOf(tenantCtx, "tenant_brandings")
	if err != nil {
		return Config{}, fmt.Errorf("tenantbranding: scope published brand: %w", err)
	}
	handle, err := r.query.Query(tenantCtx, spec)
	if err != nil {
		return Config{}, fmt.Errorf("tenantbranding: query published brand: %w", err)
	}
	var row domain.TenantBranding
	if err := handle.Where("published_at IS NOT NULL").Order("version DESC").First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Default(tenantID), nil
		}
		return Config{}, fmt.Errorf("tenantbranding: read published brand: %w", err)
	}
	cfg, _, err := Normalize(tenantID, row.ConfigJSON)
	if err != nil {
		return Config{}, fmt.Errorf("tenantbranding: published config: %w", err)
	}
	return cfg, nil
}

// StaticReader 供测试与无数据库装配使用；TenantID 始终以查询值为准，
// 避免测试桩把别的租户标识带进渲染结果。
type StaticReader struct{ Config Config }

func (s StaticReader) Published(_ context.Context, tenantID string) (Config, error) {
	cfg := s.Config
	cfg.TenantID = tenantID
	return cfg, nil
}

var _ Reader = (*GormReader)(nil)
var _ Reader = StaticReader{}
