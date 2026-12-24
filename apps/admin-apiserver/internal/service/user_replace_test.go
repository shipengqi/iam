package service_test

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	platformcred "github.com/iam-platform/iam/packages/go/platform/credentialrevocation"
)

type countingRepo struct {
	*repository.MemoryUserRepository
	writes int
}

func (r *countingRepo) Update(ctx context.Context, u *domain.User) error {
	r.writes++
	return r.MemoryUserRepository.Update(ctx, u)
}

func (r *countingRepo) Delete(ctx context.Context, id string) error {
	r.writes++
	return r.MemoryUserRepository.Delete(ctx, id)
}

type reasonCapture struct {
	*platformcred.MemorySink
	reasons []platformcred.Reason
}

func (c *reasonCapture) BumpCredentialVersion(_ context.Context, scope platformcred.Scope) error {
	c.reasons = append(c.reasons, scope.Reason)
	return nil
}

func newReasonCapture() *reasonCapture {
	return &reasonCapture{MemorySink: platformcred.NewMemorySink()}
}

type recordingTx struct {
	calls []string
}

func (t *recordingTx) Within(ctx context.Context, fn func(context.Context) error) error {
	t.calls = append(t.calls, "begin")
	if err := fn(ctx); err != nil {
		t.calls = append(t.calls, "rollback")
		return err
	}
	t.calls = append(t.calls, "commit")
	return nil
}

func newSCIMProvisioner(t *testing.T, tx ...service.TransactionRunner) (*service.SCIMProvisioner, *countingRepo, *reasonCapture, *capturingPublisher) {
	t.Helper()
	repo := &countingRepo{MemoryUserRepository: repository.NewMemoryUserRepository()}
	u := &domain.User{
		ID: "u_1", TenantID: "t_1", Username: "old", Email: "old@example.com",
		Phone: "13800000001", Status: domain.AccountActive, CredentialVersion: 1, Version: 1,
	}
	if err := repo.Create(userCtx(), u); err != nil {
		t.Fatal(err)
	}
	reasons := newReasonCapture()
	publisher := &capturingPublisher{}
	deps := testsupport.UserServiceDeps(repo, repository.NewMemoryOrgRepository(), defaultTenantConfigs{}, testsupport.NewMemberStore(repo))
	deps.Revocation = platformcred.New(reasons, platformcred.NewMemoryReporter(), time.Hour)
	deps.Publisher = publisher
	if len(tx) > 0 && tx[0] != nil {
		deps.Transaction = tx[0]
	}
	userSvc := service.NewUserService(deps)
	prov := userSvc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository())
	return prov, repo, reasons, publisher
}

func strPtr(s string) *string { return &s }

func TestReplaceCommitsManyFieldsAsOneWrite(t *testing.T) {
	tx := &recordingTx{}
	prov, repo, reasons, publisher := newSCIMProvisioner(t, tx)

	got, err := prov.ReplaceUser(userCtx(), "u_1", service.UserReplaceInput{
		Username: strPtr("new"), Email: strPtr("new@example.com"),
		Phone: strPtr("13800000002"), Status: strPtr(domain.AccountSuspended),
		DisplayName: strPtr("新名字"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if repo.writes != 1 {
		t.Fatalf("writes = %d, want 1 compound write", repo.writes)
	}
	if len(publisher.actions) != 1 || publisher.actions[0] != "updated" {
		t.Fatalf("published events = %v, want one 'updated'", publisher.actions)
	}
	if len(reasons.reasons) != 1 || reasons.reasons[0] != service.ReasonEmailChanged {
		t.Fatalf("revocation reasons = %v, want one email_changed", reasons.reasons)
	}
	if got.User.Version != 2 {
		t.Fatalf("version = %d, want one bump to 2", got.User.Version)
	}
	if want := []string{"begin", "commit"}; !reflect.DeepEqual(tx.calls, want) {
		t.Fatalf("transaction calls = %v, want %v", tx.calls, want)
	}
	if got.User.Username != "new" || got.User.DisplayName != "新名字" || got.User.Status != domain.AccountSuspended {
		t.Fatalf("compound change not fully applied: %+v", got.User)
	}
}

func TestReplaceClearsVerificationWhenIdentifierChanges(t *testing.T) {
	prov, repo, _, _ := newSCIMProvisioner(t, &recordingTx{})
	stored, err := repo.GetByID(userCtx(), "u_1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	stored.EmailVerifiedAt = &now
	stored.PhoneVerifiedAt = &now
	if err := repo.Update(userCtx(), stored); err != nil {
		t.Fatal(err)
	}

	got, err := prov.ReplaceUser(userCtx(), "u_1", service.UserReplaceInput{
		Email: strPtr("next@example.com"),
		Phone: strPtr("13800000009"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.User.EmailVerifiedAt != nil || got.User.PhoneVerifiedAt != nil {
		t.Fatalf("changed identifiers inherited verification: %+v", got.User)
	}
	reloaded, err := repo.GetByID(userCtx(), "u_1")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.EmailVerifiedAt != nil || reloaded.PhoneVerifiedAt != nil {
		t.Fatal("cleared verification must be persisted")
	}
}

func TestReplaceKeepsVerificationWhenIdentifierUnchanged(t *testing.T) {
	prov, repo, _, _ := newSCIMProvisioner(t, &recordingTx{})
	stored, err := repo.GetByID(userCtx(), "u_1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	stored.EmailVerifiedAt = &now
	stored.PhoneVerifiedAt = &now
	if err := repo.Update(userCtx(), stored); err != nil {
		t.Fatal(err)
	}

	got, err := prov.ReplaceUser(userCtx(), "u_1", service.UserReplaceInput{
		Email: strPtr("old@example.com"),
		Phone: strPtr("13800000001"),
		Title: strPtr("Lead"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.User.EmailVerifiedAt == nil || got.User.PhoneVerifiedAt == nil {
		t.Fatal("unchanged identifiers must keep their verification timestamps")
	}
}

func TestReplaceDependentRowFailurePropagates(t *testing.T) {
	prov, repo, _, publisher := newSCIMProvisioner(t, &recordingTx{})
	failure := errors.New("extension row unavailable")
	_, err := prov.ReplaceUser(userCtx(), "u_1", service.UserReplaceInput{
		DisplayName: strPtr("changed"),
		WithinTx:    func(context.Context) error { return failure },
	})
	if !errors.Is(err, failure) {
		t.Fatalf("err = %v, want the dependent-row failure", err)
	}
	if len(publisher.actions) != 0 {
		t.Fatalf("published after a failed commit: %v", publisher.actions)
	}
	if repo.writes != 1 {
		t.Fatalf("writes = %d, want the account write to have been attempted", repo.writes)
	}
}

func TestDeleteUserWithCommitsCleanupWithAccount(t *testing.T) {
	tx := &recordingTx{}
	prov, repo, _, publisher := newSCIMProvisioner(t, tx)
	calls := []string{}
	if err := prov.DeleteUserWith(userCtx(), "u_1", 0, func(context.Context) error {
		calls = append(calls, "cleanup")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if want := []string{"cleanup"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("dependent calls = %v, want %v", calls, want)
	}
	if repo.writes != 1 || len(publisher.actions) != 1 || publisher.actions[0] != "deleted" {
		t.Fatalf("writes=%d events=%v", repo.writes, publisher.actions)
	}
	if want := []string{"begin", "commit"}; !reflect.DeepEqual(tx.calls, want) {
		t.Fatalf("transaction calls = %v, want %v", tx.calls, want)
	}
}
