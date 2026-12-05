package handler

import (
	"context"
	"encoding/json"
	"errors"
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
