package service_test

import (
	"context"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/uow"
)

func TestAdminVerificationBindsConfirmationToCurrentEmail(t *testing.T) {
	repo := &auditingUserRepo{MemoryUserRepository: repository.NewMemoryUserRepository()}
	deps := testsupport.UserServiceDeps(repo, repository.NewMemoryOrgRepository(), defaultTenantConfigs{}, testsupport.NewMemberStore(repo))
	svc := service.NewUserService(deps)
	u, err := svc.Create(userCtx(), service.UserCreateInput{Email: "alice@example.com", Password: "Str0ng!Password"})
	if err != nil {
		t.Fatal(err)
	}
	phoneVerified := time.Now().UTC()
	u.PhoneVerifiedAt = &phoneVerified
	if err := repo.Update(userCtx(), u); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.MarkEmailVerified(userCtx(), u.ID, "stale@example.com"); err == nil {
		t.Fatal("stale confirmation accepted")
	}
	stored, _ := repo.GetByID(userCtx(), u.ID)
	if stored.EmailVerifiedAt != nil {
		t.Fatal("rejected confirmation changed verification state")
	}
	verified, err := svc.MarkEmailVerified(userCtx(), u.ID, u.Email)
	if err != nil {
		t.Fatal(err)
	}
	if repo.lastAction != "account.email_verified_by_admin" {
		t.Fatalf("wrong audit action: %s", repo.lastAction)
	}
	if verified.EmailVerifiedAt == nil || verified.PasswordHash != u.PasswordHash || !verified.PhoneVerifiedAt.Equal(phoneVerified) {
		t.Fatal("verification altered unrelated credentials")
	}
	if _, err := svc.MarkEmailVerified(userCtx(), u.ID, u.Email); err != nil {
		t.Fatalf("repeat confirmation: %v", err)
	}
}

type auditingUserRepo struct {
	*repository.MemoryUserRepository
	lastAction string
}

func (r *auditingUserRepo) Update(ctx context.Context, u *domain.User) error {
	r.lastAction = uow.Action(ctx)
	return r.MemoryUserRepository.Update(ctx, u)
}
