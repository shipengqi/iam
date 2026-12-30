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
	if err := s.check(ctx, tid, session); err != nil {
		return nil, err
	}
	return session, nil
}

// GetByHandle 与 Get 走同一条代际校验：按句柄读到的会话同样是「活会话」，
// 凭据代际失效后不能再被列表/撤销路径当成有效主体。
func (s *versionedStore) GetByHandle(ctx context.Context, tid, handle string) (*Session, error) {
	session, err := s.Store.GetByHandle(ctx, tid, handle)
	if err != nil {
		return nil, err
	}
	if err := s.check(ctx, tid, session); err != nil {
		return nil, err
	}
	return session, nil
}

// ListByUser 过滤掉凭据代际已失效的旧会话，确保改密/全局下线后设备列表不再展示已失效会话。
// 同一请求只读取一次权威账号状态，再比较各会话代际；账号停用、存储故障与跨租户
// 绑定错误仍按原语义 fail-closed（停用/不存在视为无有效会话，其余错误原样上抛）。
func (s *versionedStore) ListByUser(ctx context.Context, tid, uid string) ([]Session, error) {
	sessions, err := s.Store.ListByUser(ctx, tid, uid)
	if err != nil {
		return nil, err
	}
	out := make([]Session, 0, len(sessions))
	if len(sessions) == 0 {
		return out, nil
	}
	if snapshotter, ok := s.checker.(credentialstate.Snapshotter); ok {
		state, err := snapshotter.Snapshot(ctx, tid, uid)
		if err != nil {
			if errors.Is(err, credentialstate.ErrInvalid) {
				return out, nil
			}
			return nil, err
		}
		for i := range sessions {
			if sessions[i].CredentialVersion <= 0 || sessions[i].CredentialVersion != state.CredentialVersion {
				continue
			}
			out = append(out, sessions[i])
		}
		return out, nil
	}
	for i := range sessions {
		if err := s.check(ctx, tid, &sessions[i]); err != nil {
			if errors.Is(err, ErrNoSession) {
				continue
			}
			return nil, err
		}
		out = append(out, sessions[i])
	}
	return out, nil
}

// PruneStaleSessions 委托底层存储的原始代际清理，不经过 ListByUser 的凭据代际过滤：
// 清理必须能枚举到代际已失效的旧会话，否则这些记录永远无法被删除，还会占用
// MaxSessions 配额并影响淘汰选择。
func (s *versionedStore) PruneStaleSessions(ctx context.Context, tid, uid string, currentVersion int64) (int, error) {
	return s.Store.PruneStaleSessions(ctx, tid, uid, currentVersion)
}

func (s *versionedStore) check(ctx context.Context, tid string, session *Session) error {
	if err := s.checker.Check(ctx, tid, session.UserID, session.CredentialVersion); err != nil {
		if errors.Is(err, credentialstate.ErrInvalid) {
			return ErrNoSession
		}
		return err
	}
	return nil
}
