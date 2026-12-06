package tenantresolver_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/auth-service/internal/tenantresolver"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type memoryStore struct {
	entries map[string]tenantresolver.TenantRef
	err     error
}

func (m memoryStore) Lookup(_ context.Context, domain string) (tenantresolver.TenantRef, error) {
	if m.err != nil {
		return tenantresolver.TenantRef{}, m.err
	}
	ref, ok := m.entries[domain]
	if !ok {
		return tenantresolver.TenantRef{}, tenantresolver.ErrNotFound
	}
	return ref, nil
}

func TestByEmailResolvesActiveTenant(t *testing.T) {
	svc := tenantresolver.New(memoryStore{entries: map[string]tenantresolver.TenantRef{
		"corp.com": {ID: "t-corp", Status: "active"},
	}})
	got, err := svc.ByEmail(context.Background(), "Alice@CORP.COM.")
	if err != nil {
		t.Fatal(err)
	}
	if got != "t-corp" {
		t.Fatalf("tenant = %q, want t-corp", got)
	}
}

func TestByDomainFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		svc  *tenantresolver.Service
		code string
	}{
		{"unknown", tenantresolver.New(memoryStore{}), tenantresolver.CodeTenantNotFound},
		{"suspended", tenantresolver.New(memoryStore{entries: map[string]tenantresolver.TenantRef{
			"corp.com": {ID: "t-corp", Status: "suspended"},
		}}), tenantresolver.CodeTenantNotFound},
		{"store error", tenantresolver.New(memoryStore{err: errors.New("db down")}), response.CodeStateUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.svc.ByDomain(context.Background(), "corp.com")
			apiErr, ok := err.(*response.APIError)
			if !ok || apiErr.Code != tc.code {
				t.Fatalf("error = %#v, want code %s", err, tc.code)
			}
		})
	}
}

func TestByEmailRejectsNonEmail(t *testing.T) {
	svc := tenantresolver.New(memoryStore{})
	_, err := svc.ByEmail(context.Background(), "alice")
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeValidation {
		t.Fatalf("error = %#v, want validation error", err)
	}
}

func TestNewRequiresStore(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil store should panic")
		}
	}()
	tenantresolver.New(nil)
}
