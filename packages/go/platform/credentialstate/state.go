// Package credentialstate checks original authentication generations against
// the authoritative account. Missing generations never adopt the current value.
package credentialstate

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"gorm.io/gorm"
)

var ErrInvalid = errors.New("credential generation invalid: reauthentication required")

type Checker interface {
	Check(context.Context, string, string, int64) error
}

// Bumper 在账号权威记录中递增凭据代际。全局下线/改密等动作必须先完成它，
// 再写临时标记；仅写 Redis 不构成全局作废。
type Bumper interface {
	Bump(context.Context, string, string) error
}
type Store struct{ store *db.Store }

func New(store *db.Store) *Store {
	if store == nil {
		panic("credentialstate: database required")
	}
	return &Store{store: store}
}
func (s *Store) Check(ctx context.Context, tid, uid string, version int64) error {
	if tid == "" || uid == "" || version <= 0 {
		return ErrInvalid
	}
	ctx, err := db.BindTenant(ctx, tid)
	if err != nil {
		return err
	}
	q, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil)
	}
	var user domain.User
	err = q.Select("id,status,credential_version").First(&user, "id = ?", uid).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrInvalid
	}
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil)
	}
	if user.Status != domain.AccountActive || user.CredentialVersion != version {
		return ErrInvalid
	}
	return nil
}

// Bump 递增身份所属域账号的 credential_version；查询与更新同处租户隔离的
// 权威事务外，但每条语句都在 QueryTenant 约束下执行。失败一律 503。
func (s *Store) Bump(ctx context.Context, tid, uid string) error {
	if tid == "" || uid == "" {
		return response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil)
	}
	ctx, err := db.BindTenant(ctx, tid)
	if err != nil {
		return err
	}
	q, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil)
	}
	result := q.Model(&domain.User{}).Where("id = ? AND deleted_at IS NULL", uid).
		UpdateColumn("credential_version", gorm.Expr("credential_version + 1"))
	if result.Error != nil || result.RowsAffected == 0 {
		return response.NewAPIError(response.CodeStateUnavailable, "credential state unavailable", nil)
	}
	return nil
}

var _ Bumper = (*Store)(nil)
