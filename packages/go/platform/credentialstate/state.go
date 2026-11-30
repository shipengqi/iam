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
