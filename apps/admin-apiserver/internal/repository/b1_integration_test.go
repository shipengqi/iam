package repository_test

import (
	"errors"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	"github.com/iam-platform/iam/packages/go/platform/db/dbtest"
	"github.com/iam-platform/iam/packages/go/platform/membership"
	"gorm.io/gorm"
	"testing"
	"time"
)

func TestB1AccountDataAndGenerationCommitTogether(t *testing.T) {
	gdb, ctx, _, uid := dbtest.New(t)
	repo := repository.NewGormUserRepository(db.New(gdb))
	u, err := repo.GetByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	created := u.CreatedAt
	u.CreatedAt = time.Unix(1, 0)
	u.DisplayName = "new profile"
	u.CredentialVersion = 999
	if err := repo.Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	u, _ = repo.GetByID(ctx, uid)
	if u.CredentialVersion != 1 || !u.CreatedAt.Equal(created) {
		t.Fatal("profile update changed immutable facts or credentials")
	}
	stale := *u
	u.PasswordHash = "new-hash"
	if err := repo.Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	u, _ = repo.GetByID(ctx, uid)
	if u.CredentialVersion != 2 || u.PasswordHash != "new-hash" {
		t.Fatal("password and generation diverged")
	}
	stale.PasswordHash = "stale-hash"
	if err := repo.Update(ctx, &stale); !errors.Is(err, repository.ErrVersionConflict) {
		t.Fatal("stale credentials were accepted")
	}
	if err := gdb.Callback().Update().Before("gorm:update").Register("b1:fail-account", func(tx *gorm.DB) { tx.AddError(errors.New("injected commit failure")) }); err != nil {
		t.Fatal(err)
	}
	u.PasswordHash = "failed-hash"
	err = repo.Update(ctx, u)
	_ = gdb.Callback().Update().Remove("b1:fail-account")
	if err == nil {
		t.Fatal("failed update returned success")
	}
	u, _ = repo.GetByID(ctx, uid)
	if u.CredentialVersion != 2 || u.PasswordHash != "new-hash" {
		t.Fatal("failure left partial credentials")
	}
	u.Status = domain.AccountSuspended
	if err := repo.Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	u, _ = repo.GetByID(ctx, uid)
	if u.CredentialVersion != 3 {
		t.Fatal("account suspension failed to invalidate old credentials")
	}
	u.Status = domain.AccountActive
	if err := repo.Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	u, _ = repo.GetByID(ctx, uid)
	if u.CredentialVersion != 3 {
		t.Fatal("account enablement minted an extra generation")
	}
}

func TestB1UserUpdatePersistsVerificationTimestamps(t *testing.T) {
	gdb, ctx, _, uid := dbtest.New(t)
	repo := repository.NewGormUserRepository(db.New(gdb))
	u, err := repo.GetByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	verified := time.Now().UTC().Truncate(time.Microsecond)
	u.EmailVerifiedAt = &verified
	u.PhoneVerifiedAt = &verified
	if err := repo.Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	got, err := repo.GetByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	if got.EmailVerifiedAt == nil || !got.EmailVerifiedAt.Equal(verified) {
		t.Fatalf("email_verified_at not persisted: %v", got.EmailVerifiedAt)
	}
	if got.PhoneVerifiedAt == nil || !got.PhoneVerifiedAt.Equal(verified) {
		t.Fatalf("phone_verified_at not persisted: %v", got.PhoneVerifiedAt)
	}

	// 改绑时清空必须同样落库，否则新标识会继承旧的已验证状态。
	got.EmailVerifiedAt = nil
	got.PhoneVerifiedAt = nil
	if err := repo.Update(ctx, got); err != nil {
		t.Fatal(err)
	}
	cleared, err := repo.GetByID(ctx, uid)
	if err != nil {
		t.Fatal(err)
	}
	if cleared.EmailVerifiedAt != nil || cleared.PhoneVerifiedAt != nil {
		t.Fatalf("cleared verification not persisted: %v / %v", cleared.EmailVerifiedAt, cleared.PhoneVerifiedAt)
	}
}

func TestB1BindingWriterUsesCurrentMemberLifecycle(t *testing.T) {
	gdb, ctx, tid, uid := dbtest.New(t)
	database := db.New(gdb)
	memberStore := membership.New(database)
	grants := repository.NewGormRBACRepository(database)
	org := domain.Org{ID: tid + "A", TenantID: tid, Code: "A", Name: "A", Path: "/A"}
	if err := gdb.Create(&org).Error; err != nil {
		t.Fatal(err)
	}
	role := domain.Role{ID: tid + "role", TenantID: tid, Code: "viewer", Name: "viewer"}
	if err := gdb.Create(&role).Error; err != nil {
		t.Fatal(err)
	}
	assignment := []domain.UserOrg{{TenantID: tid, UserID: uid, OrgID: org.ID, IsPrimary: true}}
	if err := memberStore.Replace(ctx, uid, assignment); err != nil {
		t.Fatal(err)
	}
	members, err := memberStore.List(ctx, uid, false)
	if err != nil {
		t.Fatal(err)
	}
	original := members[0].ID
	injected := "untrusted-member-id"
	first := domain.RoleBinding{TenantID: tid, UserID: uid, OrgID: org.ID, RoleID: role.ID, MembershipID: &injected}
	if err := grants.CreateBinding(ctx, &first); err != nil {
		t.Fatal(err)
	}
	if first.MembershipID == nil || *first.MembershipID != original {
		t.Fatal("writer trusted a declared source member")
	}
	if err := memberStore.Transition(ctx, uid, original, domain.MembershipSuspended); err != nil {
		t.Fatal(err)
	}
	denied := domain.RoleBinding{TenantID: tid, UserID: uid, OrgID: org.ID, RoleID: role.ID}
	if err := grants.CreateBinding(ctx, &denied); err == nil {
		t.Fatal("paused member received a new grant")
	}
	if err := memberStore.Transition(ctx, uid, original, domain.MembershipActive); err != nil {
		t.Fatal(err)
	}
	if err := grants.DeleteBinding(ctx, first.ID); err != nil {
		t.Fatal(err)
	}
	second := domain.RoleBinding{TenantID: tid, UserID: uid, OrgID: org.ID, RoleID: role.ID}
	if err := grants.CreateBinding(ctx, &second); err != nil {
		t.Fatal("explicit regrant failed after revocation")
	}
	if err := memberStore.Replace(ctx, uid, nil); err != nil {
		t.Fatal(err)
	}
	if err := memberStore.Replace(ctx, uid, assignment); err != nil {
		t.Fatal(err)
	}
	third := domain.RoleBinding{TenantID: tid, UserID: uid, OrgID: org.ID, RoleID: role.ID}
	if err := grants.CreateBinding(ctx, &third); err != nil {
		t.Fatal(err)
	}
	if third.MembershipID == nil || *third.MembershipID == original {
		t.Fatal("regrant attached to ended lifecycle")
	}
	var total, active int64
	if err := gdb.Model(&domain.RoleBinding{}).Where("tenant_id = ?", tid).Count(&total).Error; err != nil {
		t.Fatal(err)
	}
	if err := membership.EffectiveBindings(gdb.Where("role_bindings.tenant_id = ?", tid)).Model(&domain.RoleBinding{}).Count(&active).Error; err != nil {
		t.Fatal(err)
	}
	if total != 3 || active != 1 {
		t.Fatalf("grant history/effective count: %d/%d", total, active)
	}
}
