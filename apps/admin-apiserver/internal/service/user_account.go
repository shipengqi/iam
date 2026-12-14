package service

import (
	"context"
	"errors"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

// AccountChange describes one User Account write. Apply owns the whole
// sequence between loading the account and observing the result; callers only
// say what changes and which domain facts follow the write.
type AccountChange struct {
	// Action is the domain Audit Event action for this write.
	Action string
	// Revoke is the account-scope invalidation reason. Empty means no revocation.
	Revoke platformcred.Reason
	// Event is the UserChanged event action. Empty means no event.
	Event string
	// Prepare validates and applies the intended edit to the loaded account.
	// Returning true means a no-op: no write, no event, no version bump.
	Prepare func(context.Context, *domain.User) (bool, error)
	// RevokeFor picks the invalidation reason after Prepare has established
	// which credential-bearing fields actually changed. It is used when one
	// write carries more than one kind of change.
	RevokeFor func(*domain.User) platformcred.Reason
	// WithinTx runs inside the same repository transaction as the write. Use
	// it for dependent rows that must not survive a failed account write.
	WithinTx func(context.Context) error
	// AfterWrite runs after the write has been committed. Its failure is
	// reported as unavailable because the write cannot be rolled back.
	AfterWrite func(context.Context, *domain.User) error
}

// TransactionRunner lets a compound write span the account row and its
// dependent rows. The production adapter is db.Store.Within; without it the
// module still runs against in-memory repositories in unit tests.
type TransactionRunner interface {
	Within(ctx context.Context, fn func(context.Context) error) error
}

// UserAccount is the write module for a shared User Account. Every mutating
// path crosses this one interface, so revocation, versioning, auditing and
// event publication keep the same order no matter which endpoint called it.
type UserAccount struct {
	repo       repository.UserRepository
	revocation platformcred.SubjectRevocation
	publisher  EventPublisher
	reporter   EventReporter
	clearer    LockoutClearer
	tx         TransactionRunner
}

// UserAccountDeps is the complete construction interface of the write module.
// Every adapter is required: a missing one is a composition error, never a
// request-time downgrade that pretends the side effect happened.
type UserAccountDeps struct {
	Repo       repository.UserRepository
	Revocation platformcred.SubjectRevocation
	Publisher  EventPublisher
	Reporter   EventReporter
	Clearer    LockoutClearer
	Transaction TransactionRunner
}

func NewUserAccount(deps UserAccountDeps) *UserAccount {
	if deps.Repo == nil || deps.Revocation == nil || deps.Publisher == nil ||
		deps.Reporter == nil || deps.Clearer == nil || deps.Transaction == nil {
		panic("service: incomplete UserAccount dependencies")
	}
	return &UserAccount{
		repo: deps.Repo, revocation: deps.Revocation, publisher: deps.Publisher,
		reporter: deps.Reporter, clearer: deps.Clearer, tx: deps.Transaction,
	}
}

// Apply loads, optionally revokes, edits, commits and reports one change.
// A failed revocation leaves the account untouched; a failed post-commit side
// effect cannot undo the write and is reported as unavailable instead.
func (a *UserAccount) Apply(ctx context.Context, id string, change AccountChange) (*domain.User, error) {
	u, err := a.repo.GetByID(ctx, id)
	if errors.Is(err, repository.ErrNotFound) {
		return nil, response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return nil, err
	}
	if change.Prepare != nil {
		unchanged, err := change.Prepare(ctx, u)
		if err != nil {
			return nil, err
		}
		if unchanged {
			return u, nil
		}
	}
	reason := change.Revoke
	if reason == "" && change.RevokeFor != nil {
		reason = change.RevokeFor(u)
	}
	if reason != "" {
		if err := a.Revoke(ctx, u, reason); err != nil {
			return nil, err
		}
	}
	u.UpdatedAt = time.Now().UTC()
	// The Audit Event action crosses the repository seam with the caller's
	// intent, so the persisted action names this change, not the write method.
	commit := func(txctx context.Context) error {
		if err := a.repo.Update(uow.WithAction(txctx, change.Action), u); err != nil {
			return err
		}
		if change.WithinTx != nil {
			return change.WithinTx(txctx)
		}
		return nil
	}
	if err := a.commit(ctx, commit); err != nil {
		return nil, err
	}
	a.publish(ctx, u, change.Event)
	if change.AfterWrite != nil {
		if err := change.AfterWrite(ctx, u); err != nil {
			var apiErr *response.APIError
			if errors.As(err, &apiErr) {
				return nil, err
			}
			return nil, response.NewAPIError(response.CodeStateUnavailable, "user account side effect failed", nil)
		}
	}
	return u, nil
}

// commit runs a write with its dependent rows inside one transaction when a
// runner is configured. GORM reuses the active transaction through savepoints,
// so repositories opening their own UoW still join this transaction.
func (a *UserAccount) commit(ctx context.Context, fn func(context.Context) error) error {
	return a.tx.Within(ctx, fn)
}

// Remove owns the account-deletion lifecycle: revoke, soft-delete, publish.
func (a *UserAccount) Remove(ctx context.Context, id string) error {
	return a.RemoveWith(ctx, id, nil)
}

// RemoveWith also commits dependent-row cleanup with the soft delete. A
// failed cleanup no longer leaves an orphan row behind a successful delete.
func (a *UserAccount) RemoveWith(ctx context.Context, id string, withinTx func(context.Context) error) error {
	return a.RemoveWithVersion(ctx, id, 0, withinTx)
}

// RemoveWithVersion 把条件删除（If-Match）的期望版本带进删除事务。
// expectedVersion 为 0 表示无条件删除；否则删除语句只在版本未变时命中，
// 冲突由仓储返回，调用方不能把「读到的版本」当成已提交的前提（ADMIN-19）。
func (a *UserAccount) RemoveWithVersion(ctx context.Context, id string, expectedVersion int64,
	withinTx func(context.Context) error) error {
	u, err := a.repo.GetByID(ctx, id)
	if errors.Is(err, repository.ErrNotFound) {
		return response.NewAPIError(response.CodeNotFound, "user not found", nil)
	}
	if err != nil {
		return err
	}
	if err := a.Revoke(ctx, u, platformcred.ReasonDeleted); err != nil {
		return err
	}
	commit := func(txctx context.Context) error {
		if err := a.delete(txctx, id, expectedVersion); err != nil {
			return err
		}
		if withinTx != nil {
			return withinTx(txctx)
		}
		return nil
	}
	if err := a.commit(ctx, commit); err != nil {
		return versionAwareError(err)
	}
	a.publish(ctx, u, "deleted")
	return nil
}

func (a *UserAccount) delete(ctx context.Context, id string, expectedVersion int64) error {
	if expectedVersion > 0 {
		return a.repo.DeleteVersion(uow.WithAction(ctx, "user.delete"), id, expectedVersion)
	}
	return a.repo.Delete(uow.WithAction(ctx, "user.delete"), id)
}

// versionAwareError 把仓储的版本冲突映射为 409：资源仍在，但已不是调用方
// 看到的那个版本，重试前必须重读；其余错误原样上抛。
func versionAwareError(err error) error {
	if errors.Is(err, repository.ErrVersionConflict) {
		apiErr := response.NewAPIError(response.CodeConflict, "resource version conflict", nil)
		apiErr.Cause = err
		return apiErr
	}
	return err
}

// Revoke is the single declaration point for account-scope invalidation.
// LogoutAll uses it without a write; the mutation paths call it via Apply.
func (a *UserAccount) Revoke(ctx context.Context, u *domain.User, reason platformcred.Reason) error {
	return a.revocation.Revoke(ctx, platformcred.Scope{
		TenantID: u.TenantID, UserID: u.ID, Target: platformcred.TargetAccount, Reason: reason,
	})
}

// ClearLockout is the single seam for clearing the authoritative failure count.
// A failure is reported as unavailable by the caller; it is never reported as
// a successful unlock.
func (a *UserAccount) ClearLockout(ctx context.Context, u *domain.User) error {
	return a.clearer.Clear(ctx, u.TenantID, u.ID)
}

func (a *UserAccount) publish(ctx context.Context, u *domain.User, action string) {
	if action == "" {
		return
	}
	if err := a.publisher.PublishUserChanged(ctx, u.TenantID, u.ID, action); err != nil {
		a.reporter.Degraded(ctx, u.TenantID, u.ID, action, err)
	}
}
