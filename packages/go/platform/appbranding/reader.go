package appbranding

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// Reader 是小接口：调用方只问「这个应用当前是否已发布 overlay」。
// 没有行或未发布返回 ok=false；查询失败或已发布 JSON 损坏返回 error，
// 绝不把读不到可信状态当成「没有覆盖」。
type Reader interface {
	Published(ctx context.Context, tenantID, appID string) (Overlay, bool, error)
}

// GormReader 是唯一触碰 app_brandings 已发布列的读取点。
type GormReader struct{ query db.QueryPort }

func NewGormReader(port db.QueryPort) *GormReader { return &GormReader{query: port} }

func (r *GormReader) Published(ctx context.Context, tenantID, appID string) (Overlay, bool, error) {
	if r == nil || r.query == nil {
		return Overlay{}, false, errors.New("appbranding: reader is not configured")
	}
	tenantID, appID = strings.TrimSpace(tenantID), strings.TrimSpace(appID)
	if tenantID == "" || appID == "" {
		return Overlay{}, false, errors.New("appbranding: tenant id and app id are required")
	}
	tenantCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return Overlay{}, false, fmt.Errorf("appbranding: bind tenant: %w", err)
	}
	scoped, err := db.QueryTenant(tenantCtx, r.query)
	if err != nil {
		return Overlay{}, false, fmt.Errorf("appbranding: scope published overlay: %w", err)
	}
	var row domain.AppBranding
	if err := scoped.Where("app_id = ? AND published_at IS NOT NULL", appID).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return Overlay{}, false, nil
		}
		return Overlay{}, false, fmt.Errorf("appbranding: read published overlay: %w", err)
	}
	overlay, _, err := NormalizeOverlay(row.ConfigJSON)
	if err != nil {
		return Overlay{}, false, fmt.Errorf("appbranding: published config: %w", err)
	}
	return overlay, true, nil
}

// StaticReader 供测试与无需数据库的装配注入；Published 报告是否给出 overlay。
type StaticReader struct {
	Overlay    Overlay
	HasOverlay bool
}

func (s StaticReader) Published(_ context.Context, _, _ string) (Overlay, bool, error) {
	return s.Overlay, s.HasOverlay, nil
}

var _ Reader = (*GormReader)(nil)
var _ Reader = StaticReader{}
