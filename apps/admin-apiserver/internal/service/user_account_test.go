package service_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

type orderRepo struct {
	*repository.MemoryUserRepository
	calls   *[]string
	actions *[]string
}

func (r *orderRepo) Update(ctx context.Context, u *domain.User) error {
	*r.calls = append(*r.calls, "write")
	if r.actions != nil {
		*r.actions = append(*r.actions, uow.Action(ctx))
	}
	return r.MemoryUserRepository.Update(ctx, u)
}

func (r *orderRepo) Delete(ctx context.Context, id string) error {
	*r.calls = append(*r.calls, "write")
	return r.MemoryUserRepository.Delete(ctx, id)
}

type orderRevocation struct {
	calls *[]string
	err   error
}

func (r *orderRevocation) Revoke(_ context.Context, _ platformcred.Scope) error {
	*r.calls = append(*r.calls, "revoke")
	return r.err
}

type orderPublisher struct {
	calls *[]string
}

func (p *orderPublisher) PublishUserChanged(_ context.Context, _, _ string, _ string) error {
	*p.calls = append(*p.calls, "publish")
	return nil
}

type orderClearer struct {
	calls *[]string
}

func (c *orderClearer) Clear(_ context.Context, _, _ string) error {
	*c.calls = append(*c.calls, "clear")
	return nil
}

func newUserAccount(t *testing.T) (*service.UserAccount, *orderRepo, *[]string) {
	t.Helper()
	calls := &[]string{}
	repo := &orderRepo{MemoryUserRepository: repository.NewMemoryUserRepository(), calls: calls}
	u := &domain.User{ID: "u_1", TenantID: "t_1", Status: domain.AccountActive, CredentialVersion: 1, Version: 1}
	if err := repo.Create(userCtx(), u); err != nil {
		t.Fatal(err)
	}
	account := service.NewUserAccount(repo)
	account.SetRevocation(&orderRevocation{calls: calls})
	account.SetEventPublisher(&orderPublisher{calls: calls})
	return account, repo, calls
}

func TestUserAccountApplyOrdersRevokeWritePublish(t *testing.T) {
	account, repo, calls := newUserAccount(t)
	actions := &[]string{}
	repo.actions = actions
	got, err := account.Apply(userCtx(), "u_1", service.AccountChange{
		Action: "user.suspended",
		Revoke: platformcred.ReasonDisabled,
		Event:  "suspended",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			u.Status = domain.AccountSuspended
			return false, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"revoke", "write", "publish"}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls = %v, want %v", *calls, want)
	}
	if wantActions := []string{"user.suspended"}; !reflect.DeepEqual(*actions, wantActions) {
		t.Fatalf("audit actions reaching the repository = %v, want %v", *actions, wantActions)
	}
	if got.Status != domain.AccountSuspended || got.CredentialVersion != 2 {
		t.Fatalf("account not written: %+v", got)
	}
	stored, _ := repo.GetByID(userCtx(), "u_1")
	if stored.Status != domain.AccountSuspended || stored.CredentialVersion != 2 {
		t.Fatalf("stored account not written: %+v", stored)
	}
}

func TestUserAccountRevocationFailureLeavesAccountUntouched(t *testing.T) {
	calls := &[]string{}
	repo := &orderRepo{MemoryUserRepository: repository.NewMemoryUserRepository(), calls: calls}
	u := &domain.User{ID: "u_1", TenantID: "t_1", Status: domain.AccountActive, CredentialVersion: 1, Version: 1}
	if err := repo.Create(userCtx(), u); err != nil {
		t.Fatal(err)
	}
	account := service.NewUserAccount(repo)
	account.SetRevocation(&orderRevocation{calls: calls, err: errors.New("revocation unavailable")})
	account.SetEventPublisher(&orderPublisher{calls: calls})

	_, err := account.Apply(userCtx(), "u_1", service.AccountChange{
		Action: "user.suspended",
		Revoke: platformcred.ReasonDisabled,
		Event:  "suspended",
		Prepare: func(_ context.Context, a *domain.User) (bool, error) {
			a.Status = domain.AccountSuspended
			return false, nil
		},
	})
	if err == nil {
		t.Fatal("expected revocation failure")
	}
	if want := []string{"revoke"}; !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls = %v, want %v", *calls, want)
	}
	stored, _ := repo.GetByID(userCtx(), "u_1")
	if stored.Status != domain.AccountActive || stored.CredentialVersion != 1 {
		t.Fatalf("account changed despite failed revocation: %+v", stored)
	}
}

func TestUserAccountNoOpSkipsWriteAndEvent(t *testing.T) {
	account, repo, calls := newUserAccount(t)
	got, err := account.Apply(userCtx(), "u_1", service.AccountChange{
		Action: "user.phone_changed",
		Revoke: "phone_changed",
		Event:  "phone_changed",
		Prepare: func(context.Context, *domain.User) (bool, error) {
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 0 {
		t.Fatalf("no-op still produced calls: %v", *calls)
	}
	if got.Version != 1 {
		t.Fatalf("no-op bumped version: %d", got.Version)
	}
	stored, _ := repo.GetByID(userCtx(), "u_1")
	if stored.Version != 1 {
		t.Fatalf("stored version bumped: %d", stored.Version)
	}
}

func TestUserAccountRemoveOrdersRevokeWritePublish(t *testing.T) {
	account, _, calls := newUserAccount(t)
	if err := account.Remove(userCtx(), "u_1"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"revoke", "write", "publish"}; !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls = %v, want %v", *calls, want)
	}
}

func TestUnlockPreflightHappensBeforeWrite(t *testing.T) {
	svc, ur, _ := newUserService()
	u, _ := svc.Create(userCtx(), service.UserCreateInput{Phone: "13800000009", Password: "Str0ng!Pass"})
	stored, _ := ur.GetByID(userCtx(), u.ID)
	stored.FailedCount = 5
	if err := ur.Update(userCtx(), stored); err != nil {
		t.Fatal(err)
	}

	// No LockoutClearer is injected: the preflight must fail before the DB write.
	svc.SetLockoutClearer(nil)
	_, err := svc.Unlock(userCtx(), u.ID)
	if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeStateUnavailable {
		t.Fatalf("expected UNAVAILABLE, got %v", err)
	}
	after, _ := ur.GetByID(userCtx(), u.ID)
	if after.FailedCount != 5 {
		t.Fatalf("DB was written despite missing clearer: failed_count = %d", after.FailedCount)
	}
}

func TestUserAccountAfterWriteRunsAfterCommit(t *testing.T) {
	account, _, calls := newUserAccount(t)
	clearer := &orderClearer{calls: calls}
	account.SetLockoutClearer(clearer)
	_, err := account.Apply(userCtx(), "u_1", service.AccountChange{
		Action: "user.unlocked",
		Prepare: func(_ context.Context, u *domain.User) (bool, error) {
			u.FailedCount = 0
			return false, nil
		},
		AfterWrite: func(ctx context.Context, u *domain.User) error {
			return clearer.Clear(ctx, u.TenantID, u.ID)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"write", "clear"}; !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls = %v, want %v", *calls, want)
	}
}
