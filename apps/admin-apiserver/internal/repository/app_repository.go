package repository

import (
	"context"

	"github.com/iam-platform/iam/packages/go/domain"
)

// AppRepository 是租户内的运行时 OIDC 客户端仓储。
// 读写只经 db.QueryTenant 获得租户句柄；版本/事件由 uow 在同一事务提交。
type AppRepository interface {
	Create(ctx context.Context, app *domain.App) error
	GetByID(ctx context.Context, id string) (*domain.App, error)
	GetByClientID(ctx context.Context, clientID string) (*domain.App, error)
	List(ctx context.Context) ([]domain.App, error)
	Update(ctx context.Context, app *domain.App) error
	Delete(ctx context.Context, id string) error
}
