package repository_test

import (
	"context"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
)

func newTestUser(id, phone, email string) *domain.User {
	return &domain.User{
		ID: id, TenantID: "t_1", Phone: phone, Email: email,
		Username: id, PasswordHash: "hash", Status: "active",
	}
}

func TestMemoryUserUniqueIdentifiers(t *testing.T) {
	r := repository.NewMemoryUserRepository()
	ctx := context.Background()
	if err := r.Create(ctx, newTestUser("u1", "13800000001", "a@x.com")); err != nil {
		t.Fatal(err)
	}
	if err := r.Create(ctx, newTestUser("u2", "13800000001", "b@x.com")); err != repository.ErrDuplicateCode {
		t.Fatalf("dup phone: expected ErrDuplicateCode, got %v", err)
	}
	if err := r.Create(ctx, newTestUser("u3", "13800000003", "a@x.com")); err != repository.ErrDuplicateCode {
		t.Fatalf("dup email: expected ErrDuplicateCode, got %v", err)
	}
}

func TestMemoryUserGetByIdentifiers(t *testing.T) {
	r := repository.NewMemoryUserRepository()
	ctx := context.Background()
	r.Create(ctx, newTestUser("u1", "13800000001", "a@x.com"))

	if u, err := r.GetByPhone(ctx, "13800000001"); err != nil || u.ID != "u1" {
		t.Fatalf("by phone: %+v %v", u, err)
	}
	if u, err := r.GetByEmail(ctx, "a@x.com"); err != nil || u.ID != "u1" {
		t.Fatalf("by email: %+v %v", u, err)
	}
	if u, err := r.GetByUsername(ctx, "u1"); err != nil || u.ID != "u1" {
		t.Fatalf("by username: %+v %v", u, err)
	}
	if _, err := r.GetByPhone(ctx, "999"); err != repository.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestMemoryUserSoftDeleteRemovesIndexes(t *testing.T) {
	r := repository.NewMemoryUserRepository()
	ctx := context.Background()
	r.Create(ctx, newTestUser("u1", "13800000001", "a@x.com"))

	if err := r.Delete(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.GetByID(ctx, "u1"); err != repository.ErrNotFound {
		t.Fatalf("deleted user should not be found: %v", err)
	}
	if exists, _ := r.ExistsByPhone(ctx, "13800000001"); exists {
		t.Fatal("phone index should be removed after soft delete")
	}
	list, _ := r.List(ctx, 0, 10)
	if len(list) != 0 {
		t.Fatalf("list = %d, want 0", len(list))
	}
}

func TestMemoryUserUpdateIndexes(t *testing.T) {
	r := repository.NewMemoryUserRepository()
	ctx := context.Background()
	u := newTestUser("u1", "13800000001", "a@x.com")
	r.Create(ctx, u)

	u.Phone = "13800000002"
	u.Email = "new@x.com"
	if err := r.Update(ctx, u); err != nil {
		t.Fatal(err)
	}
	if exists, _ := r.ExistsByPhone(ctx, "13800000001"); exists {
		t.Fatal("old phone index not removed")
	}
	if u, err := r.GetByPhone(ctx, "13800000002"); err != nil || u.ID != "u1" {
		t.Fatalf("new phone index not set: %+v %v", u, err)
	}
	if _, err := r.GetByEmail(ctx, "a@x.com"); err != repository.ErrNotFound {
		t.Fatal("old email index not removed")
	}
}

func TestMemoryUserSetOrgsAndListByOrg(t *testing.T) {
	r := repository.NewMemoryUserRepository()
	ctx := context.Background()
	r.Create(ctx, newTestUser("u1", "13800000001", "a@x.com"))
	r.Create(ctx, newTestUser("u2", "13800000002", "b@x.com"))

	bindings := []domain.UserOrg{
		{TenantID: "t_1", UserID: "u1", OrgID: "org_rd", IsPrimary: true},
		{TenantID: "t_1", UserID: "u2", OrgID: "org_rd", IsPrimary: false},
	}
	r.SetOrgs(ctx, "u1", bindings[:1])
	r.SetOrgs(ctx, "u2", bindings[1:])

	list, err := r.ListByOrg(ctx, "org_rd", 0, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("list by org = %d, err = %v", len(list), err)
	}
	got, _ := r.GetOrgs(ctx, "u1")
	if len(got) != 1 || got[0].OrgID != "org_rd" || !got[0].IsPrimary {
		t.Fatalf("org bindings = %+v", got)
	}

	// 替换为空
	r.SetOrgs(ctx, "u1", nil)
	list, _ = r.ListByOrg(ctx, "org_rd", 0, 10)
	if len(list) != 1 {
		t.Fatalf("after clear, list = %d, want 1", len(list))
	}
}
