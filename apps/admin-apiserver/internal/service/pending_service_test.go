package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type fakePendingRepo struct {
	deletion          repository.PendingCount
	unconfirmed       repository.PendingCount
	err               error
	observedTenantIDs []string
}

func (f *fakePendingRepo) CountDeletionRequests(ctx context.Context) (repository.PendingCount, error) {
	tenantID, _ := domain.TenantIDFromContext(ctx)
	f.observedTenantIDs = append(f.observedTenantIDs, tenantID)
	return f.deletion, f.err
}

func (f *fakePendingRepo) CountUnconfirmedAuthenticators(ctx context.Context) (repository.PendingCount, error) {
	tenantID, _ := domain.TenantIDFromContext(ctx)
	f.observedTenantIDs = append(f.observedTenantIDs, tenantID)
	return f.unconfirmed, f.err
}

func instant(t *testing.T, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestPendingServiceRequiresTenant(t *testing.T) {
	repo := &fakePendingRepo{}
	svc := service.NewPendingService(repo)
	_, err := svc.List(context.Background())
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeTenantMissing {
		t.Fatalf("expected TENANT_MISSING, got %v", err)
	}
	if len(repo.observedTenantIDs) != 0 {
		t.Fatalf("repository called without tenant: %v", repo.observedTenantIDs)
	}
}

func TestPendingServiceDropsZeroCountsAndSortsByEarliest(t *testing.T) {
	repo := &fakePendingRepo{
		deletion:    repository.PendingCount{Count: 2, EarliestAt: instant(t, "2026-12-06T12:00:00Z")},
		unconfirmed: repository.PendingCount{Count: 1, EarliestAt: instant(t, "2026-12-06T10:00:00Z")},
	}
	items, err := service.NewPendingService(repo).List(domain.WithTenant(context.Background(), "t_1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("items = %+v", items)
	}
	// 越早的待办排前面；后端只给事实，类别文案由客户端按 kind 派生。
	if items[0].Kind != service.PendingKindUnconfirmedAuthenticators || items[0].Count != 1 {
		t.Fatalf("first item = %+v", items[0])
	}
	if items[1].Kind != service.PendingKindDeletionRequests || items[1].Count != 2 {
		t.Fatalf("second item = %+v", items[1])
	}
	for _, tenantID := range repo.observedTenantIDs {
		if tenantID != "t_1" {
			t.Fatalf("repository saw tenant %q, want t_1", tenantID)
		}
	}
}

func TestPendingServiceTieBreaksByKind(t *testing.T) {
	at := instant(t, "2026-12-06T10:00:00Z")
	repo := &fakePendingRepo{
		deletion:    repository.PendingCount{Count: 1, EarliestAt: at},
		unconfirmed: repository.PendingCount{Count: 5, EarliestAt: at},
	}
	items, err := service.NewPendingService(repo).List(domain.WithTenant(context.Background(), "t_1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Kind != service.PendingKindDeletionRequests || items[1].Kind != service.PendingKindUnconfirmedAuthenticators {
		t.Fatalf("tie-break order = %+v", items)
	}
}

func TestPendingServiceEmptyListIsNotNull(t *testing.T) {
	repo := &fakePendingRepo{}
	items, err := service.NewPendingService(repo).List(domain.WithTenant(context.Background(), "t_1"))
	if err != nil {
		t.Fatal(err)
	}
	if items == nil || len(items) != 0 {
		t.Fatalf("empty items = %#v, want non-nil empty slice", items)
	}
}

func TestPendingServicePropagatesRepositoryFailure(t *testing.T) {
	want := errors.New("db down")
	repo := &fakePendingRepo{
		err:       want,
		deletion:  repository.PendingCount{Count: 3, EarliestAt: instant(t, "2026-12-06T10:00:00Z")},
	}
	items, err := service.NewPendingService(repo).List(domain.WithTenant(context.Background(), "t_1"))
	if !errors.Is(err, want) || items != nil {
		t.Fatalf("err = %v, items = %+v; partial results must not be published", err, items)
	}
}

func TestPendingServiceRejectsCountWithoutInstant(t *testing.T) {
	repo := &fakePendingRepo{deletion: repository.PendingCount{Count: 1}}
	_, err := service.NewPendingService(repo).List(domain.WithTenant(context.Background(), "t_1"))
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeInternal {
		t.Fatalf("expected INTERNAL for missing instant, got %v", err)
	}
}
