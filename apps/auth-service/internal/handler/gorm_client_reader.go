package handler

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/iam-platform/iam/apps/auth-service/internal/oidc"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
)

type GormClientReader struct{ store *db.Store }

func NewGormClientReader(store *db.Store) *GormClientReader { return &GormClientReader{store: store} }
func (r *GormClientReader) GetByClientID(ctx context.Context, tenantID, clientID string) (*Client, error) {
	ctx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var app domain.App
	err = scoped.Where("client_id = ?", clientID).First(&app).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, oidc.ErrClientNotFound
	}
	if err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "client policy unavailable", nil)
	}
	c := &Client{TenantID: tenantID, ClientID: app.ClientID, Name: app.Name, Status: app.Status,
		ClientType: app.ClientType, TokenEndpointAuthMethod: app.TokenEndpointAuthMethod, SecretHash: app.SecretHash,
		ServiceAccountID:     app.ServiceAccountID,
		BackChannelLogoutURI: app.BackChannelLogoutURI, BackChannelLogoutSessionRequired: app.BackChannelLogoutSessionRequired}
	for _, field := range []struct {
		raw string
		out *[]string
	}{
		{app.RedirectURIs, &c.RedirectURIs}, {app.GrantTypes, &c.GrantTypes}, {app.Scopes, &c.Scopes},
		{app.ResourceAudiences, &c.ResourceAudiences}, {app.PostLogoutRedirectURIs, &c.PostLogoutRedirectURIs},
	} {
		if err := json.Unmarshal([]byte(field.raw), field.out); err != nil {
			return nil, response.NewAPIError(response.CodeStateUnavailable, "invalid registered client policy", nil)
		}
	}
	if len(c.RedirectURIs) > 0 {
		c.RedirectURI = c.RedirectURIs[0]
	}
	// 业务 scope 只从应用自助注册的 active 权限点目录派生。
	// 这里必须显式填充空切片：nil 在 Client.Check 中保留给单测夹具，
	// 生产路径不允许因为目录为空而回退到 apps.scopes 的自由字符串。
	var points []domain.AppPermissionPoint
	if err := scoped.Where("tenant_id = ? AND app_id = ? AND status = ?", tenantID, app.ID, "active").
		Find(&points).Error; err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "client permission points unavailable", nil)
	}
	c.PermissionPoints = make([]string, 0, len(points))
	for _, point := range points {
		c.PermissionPoints = append(c.PermissionPoints, point.Code)
	}
	// 自定义 audience 的 host 必须仍能通过域名验证；suspended 或宽限期结束
	// 后这里立即不再返回，新 token 不再签发该 audience。
	grace := time.Now().UTC().Add(-7 * 24 * time.Hour)
	var domains []domain.AppVerifiedDomain
	if err := scoped.Where("tenant_id = ? AND app_id = ? AND status IN ? AND expires_at > ?",
		tenantID, app.ID, []string{"verified", "expired"}, grace).
		Distinct("domain").Find(&domains).Error; err != nil {
		return nil, response.NewAPIError(response.CodeStateUnavailable, "client verified domains unavailable", nil)
	}
	c.VerifiedDomains = make([]string, 0, len(domains))
	for _, row := range domains {
		c.VerifiedDomains = append(c.VerifiedDomains, row.Domain)
	}
	return c, nil
}

func (r *GormClientReader) Userinfo(ctx context.Context, tenantID, userID string) (*domain.User, error) {
	ctx, err := db.BindTenant(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	scoped, err := db.QueryTenant(ctx, r.store)
	if err != nil {
		return nil, err
	}
	var user domain.User
	if err := scoped.Where("id = ?", userID).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, oidc.ErrTokenRevoked
		}
		return nil, response.NewAPIError(response.CodeStateUnavailable, "userinfo unavailable", nil)
	}
	if !user.CanAuthenticate() {
		return nil, oidc.ErrTokenRevoked
	}
	return &user, nil
}
