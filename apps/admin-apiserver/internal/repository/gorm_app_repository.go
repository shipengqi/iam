package repository

import (
	"context"
	"time"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/uow"
	"gorm.io/gorm"
)

type GormAppRepository struct{ store *db.Store }

func NewGormAppRepository(store *db.Store) *GormAppRepository {
	return &GormAppRepository{store: store}
}

func (r *GormAppRepository) scoped(ctx context.Context) (*gorm.DB, error) {
	return db.QueryTenant(ctx, r.store)
}

// 客户端生命周期变化是授权策略变化：递增版本并写 outbox，让各 auth 副本按
// 当前权威策略重判；不再依赖旧缓存把停用的客户端当成可用。
func (r *GormAppRepository) commit(ctx context.Context, action string, affected []string, fn func(context.Context) error) error {
	return uow.New(r.store).Change(ctx, action, affected, fn)
}

func (r *GormAppRepository) Create(ctx context.Context, app *domain.App) error {
	if _, err := tenantForDeclared(ctx, app.TenantID); err != nil {
		return err
	}
	return r.commit(ctx, "app.create", []string{app.ID, app.ClientID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		// 非机器 app 的 ServiceAccountID 零值是空串；唯一索引按 NULL 不去重，
		// 空串却会被当作有效值，导致同租户第二个普通 app 冲突。留空时省略该列，
		// 让数据库写入 NULL。
		if app.ServiceAccountID == "" {
			s = s.Omit("service_account_id")
		}
		return duplicateError(s.Create(app).Error)
	})
}

func (r *GormAppRepository) GetByID(ctx context.Context, id string) (*domain.App, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var app domain.App
	if err := s.First(&app, "id = ?", id).Error; err != nil {
		if isNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &app, nil
}

func (r *GormAppRepository) GetByClientID(ctx context.Context, clientID string) (*domain.App, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var app domain.App
	if err := s.First(&app, "client_id = ?", clientID).Error; err != nil {
		if isNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &app, nil
}

// GetByServiceAccountID 按机器 subject 查询同租户 app，供 RBAC 绑定校验使用。
// 空 subject 直接返回 not found，避免退化成列表查询。
func (r *GormAppRepository) GetByServiceAccountID(ctx context.Context, subject string) (*domain.App, error) {
	if subject == "" {
		return nil, ErrNotFound
	}
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var app domain.App
	if err := s.First(&app, "service_account_id = ?", subject).Error; err != nil {
		if isNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &app, nil
}

func (r *GormAppRepository) List(ctx context.Context) ([]domain.App, error) {
	s, err := r.scoped(ctx)
	if err != nil {
		return nil, err
	}
	var list []domain.App
	if err := s.Order("created_at DESC").Limit(ListCap).Find(&list).Error; err != nil {
		return nil, err
	}
	return list, nil
}

func (r *GormAppRepository) Update(ctx context.Context, app *domain.App) error {
	if _, err := tenantForDeclared(ctx, app.TenantID); err != nil {
		return err
	}
	// 与 Create 一致：空串必须落 NULL，否则普通 app 之间互相撞唯一索引。
	var serviceAccountID any
	if app.ServiceAccountID != "" {
		serviceAccountID = app.ServiceAccountID
	}
	return r.commit(ctx, "app.update", []string{app.ID}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		var prev domain.App
		if err := s.First(&prev, "id = ?", app.ID).Error; err != nil {
			if isNotFound(err) {
				return ErrNotFound
			}
			return err
		}
		res := s.Model(&domain.App{}).Where("id = ?", app.ID).Updates(map[string]any{
			"name":                                 app.Name,
			"service_account_id":                   serviceAccountID,
			"client_type":                          app.ClientType,
			"token_endpoint_auth_method":           app.TokenEndpointAuthMethod,
			"secret_hash":                          app.SecretHash,
			"redirect_uris":                        app.RedirectURIs,
			"post_logout_redirect_uris":            app.PostLogoutRedirectURIs,
			"back_channel_logout_uri":              app.BackChannelLogoutURI,
			"back_channel_logout_session_required": app.BackChannelLogoutSessionRequired,
			"grant_types":                          app.GrantTypes,
			"scopes":                               app.Scopes,
			"resource_audiences":                   app.ResourceAudiences,
			"allowed_origins":                      app.AllowedOrigins,
			"status":                               app.Status,
			"updated_at":                           app.UpdatedAt,
		})
		if res.Error != nil {
			return duplicateError(res.Error)
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		// 应用从 client_credentials 转换或更换机器主体时，同事务撤销旧服务账号的孤儿角色绑定。
		if prev.ServiceAccountID != "" && prev.ServiceAccountID != app.ServiceAccountID {
			if err := s.Model(&domain.RoleBinding{}).
				Where("user_id = ? AND revoked_at IS NULL", prev.ServiceAccountID).
				Update("revoked_at", time.Now().UTC()).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *GormAppRepository) Delete(ctx context.Context, id string) error {
	return r.commit(ctx, "app.delete", []string{id}, func(ctx context.Context) error {
		s, err := r.scoped(ctx)
		if err != nil {
			return err
		}
		var prev domain.App
		if err := s.First(&prev, "id = ?", id).Error; err != nil {
			if isNotFound(err) {
				return ErrNotFound
			}
			return err
		}
		res := s.Where("id = ?", id).Delete(&domain.App{})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrNotFound
		}
		// 删除服务账号应用时同事务撤销其孤儿 role_bindings，避免残留无效主体授权。
		if prev.ServiceAccountID != "" {
			if err := s.Model(&domain.RoleBinding{}).
				Where("user_id = ? AND revoked_at IS NULL", prev.ServiceAccountID).
				Update("revoked_at", time.Now().UTC()).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

var _ AppRepository = (*GormAppRepository)(nil)
