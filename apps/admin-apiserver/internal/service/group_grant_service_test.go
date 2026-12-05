package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/db"
	iamrbac "github.com/iam-platform/iam/packages/go/rbac"
)

type fakeEffective struct {
	bindings []iamrbac.RoleBinding
	err      error
}

func (f fakeEffective) LoadForGroup(context.Context, string, string) ([]iamrbac.RoleBinding, error) {
	return f.bindings, f.err
}

func TestGroupGrantServiceValidationAndLifecycle(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t1")
	repo := repository.NewMemoryGroupGrantRepository()
	repo.Seed(domain.SCIMGroup{ID: "g1", TenantID: "t1", DisplayName: "Readers"},
		domain.Role{ID: "r1", TenantID: "t1", Code: "reader", ScopeType: domain.ScopeTenant})
	repo.Seed(domain.SCIMGroup{ID: "g2", TenantID: "t1", DisplayName: "Admins"},
		domain.Role{ID: "super", TenantID: "t1", Code: "superadmin", ScopeType: domain.ScopeTenant})
	svc := service.NewGroupGrantService(repo, fakeEffective{bindings: []iamrbac.RoleBinding{
		{TenantID: "t1", Subject: "u1", Role: "reader"},
	}})

	if _, err := svc.Create(ctx, service.GroupBindingInput{GroupID: " ", RoleID: "r1"}); err == nil {
		t.Fatal("empty group must be rejected")
	}
	if _, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "super"}); err == nil {
		t.Fatal("superadmin must be rejected")
	}
	binding, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"})
	if err != nil || binding.ID == "" {
		t.Fatalf("create = %+v / %v", binding, err)
	}
	if _, err := svc.Create(ctx, service.GroupBindingInput{GroupID: "g1", RoleID: "r1"}); err == nil {
		t.Fatal("duplicate active binding must be rejected")
	}
	list, err := svc.List(ctx, "g1")
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v / %v", list, err)
	}
	effective, err := svc.EffectiveGrants(ctx, "g1")
	if err != nil || len(effective) != 1 || effective[0].UserID != "u1" || effective[0].Role != "reader" {
		t.Fatalf("effective = %+v / %v", effective, err)
	}
	if err := svc.Revoke(ctx, binding.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Revoke(ctx, binding.ID); !errors.Is(err, repository.ErrNotFound) {
		t.Fatalf("second revoke = %v", err)
	}
	list, err = svc.List(ctx, "g1")
	if err != nil || len(list) != 0 {
		t.Fatalf("list after revoke = %+v / %v", list, err)
	}
}

func TestGroupGrantServiceTenantAndReaderFailClosed(t *testing.T) {
	repo := repository.NewMemoryGroupGrantRepository()
	svc := service.NewGroupGrantService(repo, nil)
	if _, err := svc.Create(context.Background(), service.GroupBindingInput{GroupID: "g1", RoleID: "r1"}); !errors.Is(err, db.ErrTenantContextMissing) {
		t.Fatalf("create without tenant = %v", err)
	}
	ctx := domain.WithTenant(context.Background(), "t1")
	if _, err := svc.EffectiveGrants(ctx, "g1"); err == nil {
		t.Fatal("effective grants without reader must fail closed")
	}
}
