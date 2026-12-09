package service_test

import (
	"context"
	"errors"
	"sort"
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
	var notifiedTenant, notifiedID string
	svc := service.NewABACService(repo, func(tenantID string, ids ...string) {
		notifiedTenant, notifiedID = tenantID, ids[0]
	})

	enabled := true
	policy, err := svc.Create(abacCtx(), service.ABACPolicyInput{
		Name: "  owner-get  ", Effect: "  ALLOW ",
		Resource: " /api/v1/orders/* ", Action: " get ",
		Conditions: map[string]any{"attr": "resource.owner_id", "op": "pr"},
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
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore(), nil)
	policy, err := svc.Create(abacCtx(), service.ABACPolicyInput{
		Effect: "deny", Resource: "/r", Action: "get",
	})
	if err != nil {
		t.Fatal(err)
	}
	if policy.Name != policy.ID || !policy.Enabled {
		t.Fatalf("defaults wrong: %+v", policy)
	}
	if policy.ConditionJSON != "{}" {
		t.Fatalf("nil conditions must be stored as unconditional empty object, got %q", policy.ConditionJSON)
	}
}

func TestABACCreateRejectsInvalidInput(t *testing.T) {
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore(), nil)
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
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore(), nil)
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
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore(), nil)
	if _, _, err := svc.List(abacCtx(), "", 0, 201); err == nil {
		t.Fatal("limit > 200 must be rejected")
	}
	if _, _, err := svc.List(abacCtx(), "", -1, 20); err == nil {
		t.Fatal("negative offset must be rejected")
	}
}

func TestABACListFiltersBySearchAndPaginates(t *testing.T) {
	svc := service.NewABACService(repository.NewMemoryABACPolicyStore(), nil)
	_, err := svc.Create(abacCtx(), service.ABACPolicyInput{Effect: "allow", Resource: "/orders", Action: "get", Name: "owner-get"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Create(abacCtx(), service.ABACPolicyInput{Effect: "allow", Resource: "/products", Action: "list", Name: "public-list"})
	if err != nil {
		t.Fatal(err)
	}

	items, total, err := svc.List(abacCtx(), "owner", 0, 10)
	if err != nil || total != 1 || len(items) != 1 || items[0].Name != "owner-get" {
		t.Fatalf("search = owner: total=%d items=%+v err=%v", total, items, err)
	}
	first, total, err := svc.List(abacCtx(), "", 0, 1)
	if err != nil || total != 2 || len(first) != 1 {
		t.Fatalf("page 1: total=%d items=%+v err=%v", total, first, err)
	}
	second, total, err := svc.List(abacCtx(), "", 1, 1)
	if err != nil || total != 2 || len(second) != 1 {
		t.Fatalf("page 2: total=%d items=%+v err=%v", total, second, err)
	}
	names := []string{first[0].Name, second[0].Name}
	sort.Strings(names)
	if names[0] != "owner-get" || names[1] != "public-list" {
		t.Fatalf("paged names = %v, want both policies exactly once", names)
	}
}

func TestABACCreateRejectsInvalidConditionsBeforePersist(t *testing.T) {
	repo := repository.NewMemoryABACPolicyStore()
	svc := service.NewABACService(repo, nil)
	cases := []map[string]any{
		{"attr": "user.department", "op": "matches", "value": "eng"},
		{"attr": "user.department"},
		{"attr": "user.department", "op": "eq"},
		{"attr": "user.department", "op": "in", "value": "eng"},
		{"all": []any{}, "any": []any{map[string]any{"attr": "a", "op": "pr"}}},
		{"attr": "a", "op": "pr", "unknown": true},
		{"all": []any{map[string]any{"attr": "a", "op": "pr"}}, "not": map[string]any{"attr": "b", "op": "pr"}},
	}
	for _, conditions := range cases {
		_, err := svc.Create(abacCtx(), service.ABACPolicyInput{
			Effect: "allow", Resource: "/r", Action: "get", Conditions: conditions,
		})
		var apiErr *response.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
			t.Fatalf("conditions %v must fail validation, got %v", conditions, err)
		}
	}
	if total, err := repo.Count(abacCtx(), ""); err != nil || total != 0 {
		t.Fatalf("invalid conditions persisted: total=%d err=%v", total, err)
	}
}
