package service_test

import (
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

func TestBuiltinAppCannotBeDeletedOrDisabled(t *testing.T) {
	builtin := &domain.App{ID: "app-console", ClientID: "console", Builtin: true}
	if err := service.CheckBuiltinDelete(builtin); err == nil {
		t.Fatal("builtin app deletion must be rejected")
	}
	if err := service.CheckBuiltinStatus(builtin, "disabled"); err == nil {
		t.Fatal("builtin app disable must be rejected")
	}
	for _, status := range []string{"", "active"} {
		if err := service.CheckBuiltinStatus(builtin, status); err != nil {
			t.Fatalf("status %q must be allowed: %v", status, err)
		}
	}
}

func TestRegularAppCanBeDeletedAndDisabled(t *testing.T) {
	regular := &domain.App{ID: "app-1", ClientID: "demo"}
	if err := service.CheckBuiltinDelete(regular); err != nil {
		t.Fatalf("regular app deletion must be allowed: %v", err)
	}
	if err := service.CheckBuiltinStatus(regular, "disabled"); err != nil {
		t.Fatalf("regular app disable must be allowed: %v", err)
	}
}
