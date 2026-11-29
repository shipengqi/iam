package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func abacCtx() context.Context { return domain.WithTenant(context.Background(), "t_abac") }

func TestABACCreateNormalizesAndNotifies(t *testing.T) {
	repo := repository.NewMemoryABACPolicyStore()
	svc := service.NewABACService(repo)
	var notifiedTenant, notifiedID string
	svc.SetNotifier(func(tenantID string, ids ...string) {
		notifiedTenant, notifiedID = tenantID, ids[0]
	})

	enabled := true
	policy, err := svc.Create(abacCtx(), service.ABACPolicyInput{
		Name: "  owner-get  ", Effect: "  ALLOW ",
		Resource: " /api/v1/orders/* ", Action: " get ",
		Conditions: map[string]any{"attr": "resource.owner_id"},
		Priority:   10, Enabled: &enabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(policy.ID, "abac_") || len(policy.ID) <= len("abac_") {
		t.Fatalf("id must use service ID generator, got %q", policy.ID)
	}
	if policy.Name != "owner-get" || policy.Effect != "allow" ||
		policy.Resource != "/api/v1/orders/*" || policy.Action != "get" {
		t.Fatalf("fields not normalized: %+v", policy)
	}
	if policy.CreatedAt.IsZero() || policy.UpdatedAt.IsZero() || policy.CreatedAt != policy.UpdatedAt {
		t.Fatalf("timestamps must be set once: %+v", policy)
	}
	if notifiedTenant != "t_abac" || notifiedID != policy.ID {
		t.Fatalf("notifier not called: tenant=%q id=%q", notifiedTenant, notifiedID)
	}
}

func TestABACCreateDefaultsNameAndEnabled(t *testing.T) {
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore())
	policy, err := svc.Create(abacCtx(), service.ABACPolicyInput{
		Effect: "deny", Resource: "/r", Action: "get",
	})
	if err != nil {
		t.Fatal(err)
	}
	if policy.Name != policy.ID || !policy.Enabled {
		t.Fatalf("defaults wrong: %+v", policy)
	}
	if policy.ConditionJSON != "null" {
		t.Fatalf("nil conditions keep legacy json.Marshal behavior, got %q", policy.ConditionJSON)
	}
}

func TestABACCreateRejectsInvalidInput(t *testing.T) {
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore())
	cases := []service.ABACPolicyInput{
		{Effect: "maybe", Resource: "/r", Action: "get"},
		{Effect: "allow", Resource: " ", Action: "get"},
		{Effect: "allow", Resource: "/r", Action: ""},
	}
	for _, in := range cases {
		_, err := svc.Create(abacCtx(), in)
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation || apiErr.HTTPStatus != 400 {
			t.Fatalf("want 400 validation for %+v, got %v", in, err)
		}
	}
}

func TestABACUpdatePreservesIdentityAndNotifies(t *testing.T) {
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore())
	created, err := svc.Create(abacCtx(), service.ABACPolicyInput{Effect: "allow", Resource: "/r", Action: "get", Priority: 1})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	updated, err := svc.Update(abacCtx(), created.ID, service.ABACPolicyInput{
		Name: "renamed", Effect: "DENY", Resource: "/r2", Action: "post", Priority: 9,
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.ID != created.ID || updated.CreatedAt != created.CreatedAt {
		t.Fatalf("identity changed: %+v", updated)
	}
	if updated.Effect != "deny" || updated.Resource != "/r2" || updated.Priority != 9 {
		t.Fatalf("update not normalized: %+v", updated)
	}
	if !updated.UpdatedAt.After(created.UpdatedAt) {
		t.Fatalf("updated_at not advanced: %v -> %v", created.UpdatedAt, updated.UpdatedAt)
	}
}

func TestABACListRejectsOutOfRangePage(t *testing.T) {
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore())
	if _, _, err := svc.List(abacCtx(), 0, 201); err == nil {
		t.Fatal("limit > 200 must be rejected")
	}
	if _, _, err := svc.List(abacCtx(), -1, 20); err == nil {
		t.Fatal("negative offset must be rejected")
	}
}
