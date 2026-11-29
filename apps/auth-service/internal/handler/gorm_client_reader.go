package handler

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

// GormClientReader 从数据库读取已注册应用（OIDC Client）。
type GormClientReader struct{ store *db.Store }

func NewGormClientReader(store *db.Store) *GormClientReader {
	return &GormClientReader{store: store}
}

func (r *GormClientReader) GetByClientID(ctx context.Context, tenantID, clientID string) (*Client, error) {
	// 用 WithTenant 确保 Scoped 注入正确租户，防止跨租户读取 client。
	ctx = domain.WithTenant(ctx, tenantID)
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var app domain.App
	err = scoped.Where("client_id = ? AND status = ?", clientID, "active").First(&app).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errors.New("client not found")
	}
	if err != nil {
		return nil, err
	}
	var redirectURI string
	var uris []string
	_ = json.Unmarshal([]byte(app.RedirectURIs), &uris)
	if len(uris) > 0 {
		redirectURI = uris[0]
	}
	return &Client{TenantID: tenantID, ClientID: app.ClientID, RedirectURI: redirectURI, Name: app.Name}, nil
}
