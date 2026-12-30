// Package credentialstate checks original authentication generations against
// the authoritative account. Missing generations never adopt the current value.
package credentialstate

import (
	"context"
	"errors"
	"fmt"

	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/authoritative"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"gorm.io/gorm"
)

var (
	// ErrInvalid 表示代际不匹配或用户账号不可认证（业务结果，需重新认证）。
	ErrInvalid = errors.New("credential generation invalid: reauthentication required")
	// ErrAccountDisabled 表示用户账号已被停用或挂起（与 ErrInvalid 同时可被 errors.Is 识别）。
	ErrAccountDisabled = errors.New("credential state: user account disabled")
	// ErrAccountNotFound 表示用户账号在身份所属域不存在（业务结果，不是权威状态不可用）。
	ErrAccountNotFound = errors.New("credential state: user account not found")
)

type Checker interface {
	Check(context.Context, string, string, int64) error
}

// AccountState 是某一时刻从权威账号记录读取到的凭据状态。
type AccountState struct {
	CredentialVersion int64
}

// Snapshotter 一次读取账号权威状态，供同一请求内多个代际比较复用，避免按
// 会话逐条重复查询。错误语义与 Check 一致：账号不存在、不可认证或输入缺失
// 属于业务结果（ErrInvalid，停用同时可被 ErrAccountDisabled 识别）；存储故障
// 与跨租户绑定错误必须原样返回，调用方 fail-closed。
type Snapshotter interface {
	Snapshot(context.Context, string, string) (AccountState, error)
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
	state, err := s.Snapshot(ctx, tid, uid)
	if err != nil {
		return err
	}
	if state.CredentialVersion != version {
		return ErrInvalid
	}
	return nil
}

// Snapshot 读取一次账号权威状态。调用方在同一请求内比较多个会话代际时
// 必须复用该结果，而不是对每条会话重复 Check。
func (s *Store) Snapshot(ctx context.Context, tid, uid string) (AccountState, error) {
	if tid == "" || uid == "" {
		return AccountState{}, ErrInvalid
	}
	ctx, err := db.BindTenant(ctx, tid)
	if err != nil {
		return AccountState{}, err
	}
	scope := authoritative.Scope{Domain: "credential_state", TenantID: tid, UserID: uid}
	q, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return AccountState{}, authoritative.Unavailable(scope, "query_tenant", err)
	}
	var user domain.User
	err = q.Select("id,status,credential_version").First(&user, "id = ?", uid).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return AccountState{}, ErrInvalid
	}
	if err != nil {
		return AccountState{}, authoritative.Unavailable(scope, "load_user", err)
	}
	if !user.CanAuthenticate() {
		return AccountState{}, fmt.Errorf("%w: %w", ErrAccountDisabled, ErrInvalid)
	}
	return AccountState{CredentialVersion: user.CredentialVersion}, nil
}

// Bump 递增身份所属域账号的 credential_version；查询与更新同处租户隔离的
// 权威事务外，但每条语句都在 QueryTenant 约束下执行。只有基础设施不可用
// 才经 authoritative 返回 503；找不到用户账号是业务结果。
func (s *Store) Bump(ctx context.Context, tid, uid string) error {
	scope := authoritative.Scope{Domain: "credential_state", TenantID: tid, UserID: uid}
	if tid == "" || uid == "" {
		return authoritative.Unavailable(scope, "validate", errors.New("tenant_id and user_id required"))
	}
	ctx, err := db.BindTenant(ctx, tid)
	if err != nil {
		return err
	}
	q, err := db.QueryTenant(ctx, s.store)
	if err != nil {
		return authoritative.Unavailable(scope, "query_tenant", err)
	}
	result := q.Model(&domain.User{}).Where("id = ? AND deleted_at IS NULL", uid).
		UpdateColumn("credential_version", gorm.Expr("credential_version + 1"))
	if result.Error != nil {
		return authoritative.Unavailable(scope, "bump_credential_version", result.Error)
	}
	if result.RowsAffected == 0 {
		// 用户账号不存在是业务结果，不能冒充权威状态不可用（ADR-0005）。
		return ErrAccountNotFound
	}
	return nil
}

var _ Bumper = (*Store)(nil)
var _ Snapshotter = (*Store)(nil)
