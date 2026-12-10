package handler

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/appbranding"
	"github.com/iam-platform/iam/packages/go/platform/brandresolve"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// AppBrandSource 把已注册应用映射成品牌覆盖来源：只有同租户、active 且
// 已发布 overlay 的应用才提供覆盖。未知或停用 client 一律视为「无覆盖」，
// 让登录页照常渲染；权威拒绝发生在 /oauth2/authorize 的 invalid_client。
type AppBrandSource struct{ store *db.Store }

func NewAppBrandSource(store *db.Store) *AppBrandSource { return &AppBrandSource{store: store} }

func (s *AppBrandSource) PublishedByClientID(
	ctx context.Context, tenantID, clientID string,
) (appbranding.Overlay, bool, error) {
	if s == nil || s.store == nil {
		return appbranding.Overlay{}, false, errors.New("app brand source: store is not configured")
	}
	tenantID, clientID = strings.TrimSpace(tenantID), strings.TrimSpace(clientID)
	if tenantID == "" || clientID == "" {
		return appbranding.Overlay{}, false, nil
	}
	tenantCtx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return appbranding.Overlay{}, false, fmt.Errorf("app brand source: bind tenant: %w", err)
	}
	// 两次查询都走同一个租户句柄：client_id 只作查询键，品牌内容只来自数据库。
	scoped, err := db.QueryTenant(tenantCtx, s.store)
	if err != nil {
		return appbranding.Overlay{}, false, fmt.Errorf("app brand source: scope tenant: %w", err)
	}
	var app domain.App
	if err := scoped.Where("client_id = ?", clientID).First(&app).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return appbranding.Overlay{}, false, nil
		}
		return appbranding.Overlay{}, false, fmt.Errorf("app brand source: read client: %w", err)
	}
	if app.Status != "active" {
		return appbranding.Overlay{}, false, nil
	}
	var row domain.AppBranding
	if err := scoped.Where("app_id = ? AND published_at IS NOT NULL", app.ID).First(&row).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return appbranding.Overlay{}, false, nil
		}
		return appbranding.Overlay{}, false, fmt.Errorf("app brand source: read overlay: %w", err)
	}
	overlay, _, err := appbranding.NormalizeOverlay(row.ConfigJSON)
	if err != nil {
		return appbranding.Overlay{}, false, fmt.Errorf("app brand source: published overlay: %w", err)
	}
	return overlay, true, nil
}

var _ brandresolve.AppSource = (*AppBrandSource)(nil)
