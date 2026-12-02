package sso

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/credentialstate"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"time"
)

type versionedStore struct {
	Store
	checker credentialstate.Checker
}

// Touch 不包装：它只滑动登录会话有效期，不改变凭据代际判定；代际校验发生在
// Create/Get。嵌入的 Store.Touch 已满足共享契约（缺失/过期返回 ErrNoSession），
// 因此无需在这里重复一层校验或额外查库。

func NewVersionedStore(store Store, checker credentialstate.Checker) Store {
	if store == nil || checker == nil {
		panic("sso: store and credential checker required")
	}
	return &versionedStore{Store: store, checker: checker}
}
func (s *versionedStore) Create(ctx context.Context, tid, uid string, ttl time.Duration) (*Session, error) {
	if err := s.checker.Check(ctx, tid, uid, domain.CredentialVersionFromContext(ctx)); err != nil {
		if errors.Is(err, credentialstate.ErrInvalid) {
			return nil, response.NewAPIError(response.CodeUnauthorized, "reauthentication required", nil)
		}
		return nil, err
	}
	return s.Store.Create(ctx, tid, uid, ttl)
}
func (s *versionedStore) Get(ctx context.Context, tid, id string) (*Session, error) {
	session, err := s.Store.Get(ctx, tid, id)
	if err != nil {
		return nil, err
	}
	if err := s.checker.Check(ctx, tid, session.UserID, session.CredentialVersion); err != nil {
		if errors.Is(err, credentialstate.ErrInvalid) {
			return nil, ErrNoSession
		}
		return nil, err
	}
	return session, nil
}
