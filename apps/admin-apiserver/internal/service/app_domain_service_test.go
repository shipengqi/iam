package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/domainverify"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

type memoryDomainRepo struct {
	rows map[string]domain.AppVerifiedDomain
	now  time.Time
}

func newMemoryDomainRepo() *memoryDomainRepo {
	return &memoryDomainRepo{rows: map[string]domain.AppVerifiedDomain{}, now: time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)}
}

func domainKey(appID, name string) string { return appID + "|" + name }

func (m *memoryDomainRepo) Get(_ context.Context, appID, name string) (*domain.AppVerifiedDomain, error) {
	row, ok := m.rows[domainKey(appID, name)]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return &row, nil
}

func (m *memoryDomainRepo) Save(_ context.Context, row domain.AppVerifiedDomain) error {
	m.rows[domainKey(row.AppID, row.Domain)] = row
	return nil
}

func (m *memoryDomainRepo) UsableHosts(_ context.Context, appID string, now time.Time) ([]string, error) {
	grace := now.Add(-7 * 24 * time.Hour)
	out := []string{}
	for _, row := range m.rows {
		if row.AppID != appID || row.ExpiresAt == nil || !row.ExpiresAt.After(grace) {
			continue
		}
		if row.Status == DomainVerified || row.Status == DomainExpired {
			out = append(out, row.Domain)
		}
	}
	return out, nil
}

func (m *memoryDomainRepo) Due(_ context.Context, now time.Time, _ int) ([]domain.AppVerifiedDomain, error) {
	out := []domain.AppVerifiedDomain{}
	for _, row := range m.rows {
		if (row.Status == DomainVerified || row.Status == DomainExpired) && row.ExpiresAt != nil && !row.ExpiresAt.After(now) {
			out = append(out, row)
		}
	}
	return out, nil
}

func (m *memoryDomainRepo) Advance(_ context.Context, now time.Time) error {
	grace := now.Add(-7 * 24 * time.Hour)
	for key, row := range m.rows {
		if row.Status == DomainVerified && row.ExpiresAt != nil && !row.ExpiresAt.After(now) {
			row.Status = DomainExpired
		}
		if row.Status == DomainExpired && row.ExpiresAt != nil && row.ExpiresAt.Before(grace) {
			row.Status = DomainSuspended
		}
		m.rows[key] = row
	}
	return nil
}

type fakeFetcher struct {
	doc domainverify.Document
	err error
}

func (f fakeFetcher) Fetch(context.Context, string) (domainverify.Document, error) {
	return f.doc, f.err
}

func newDomainService(t *testing.T, repo *memoryDomainRepo, fetcher domainverify.Fetcher) (*AppDomainService, *time.Time) {
	t.Helper()
	svc := NewAppDomainService(repo, fetcher)
	now := repo.now
	svc.now = func() time.Time { return now }
	svc.challenge = func() (string, error) { return "challenge-1", nil }
	return svc, &now
}

func domainContext() context.Context {
	return domain.WithTenant(context.Background(), "t1")
}

func TestAppDomainVerifyFlow(t *testing.T) {
	repo := newMemoryDomainRepo()
	fetcher := fakeFetcher{doc: domainverify.Document{
		Resource: "https://api.example.com", IAMChallenge: "challenge-1",
	}}
	svc, _ := newDomainService(t, repo, fetcher)

	started, err := svc.Start(domainContext(), "app1", "api.example.com")
	if err != nil || started.Status != DomainPending || started.Challenge != "challenge-1" || started.ExpiresIn != 86400 {
		t.Fatalf("start = %+v / %v", started, err)
	}
	row, err := repo.Get(domainContext(), "app1", "api.example.com")
	if err != nil || row.Status != DomainPending || row.ExpiresAt == nil || !row.ExpiresAt.Equal(repo.now.Add(24*time.Hour)) {
		t.Fatalf("pending row = %+v / %v", row, err)
	}

	completed, err := svc.Complete(domainContext(), "app1", "api.example.com")
	if err != nil || completed.Status != DomainVerified || completed.VerifiedAt == nil || completed.ExpiresAt == nil {
		t.Fatalf("complete = %+v / %v", completed, err)
	}
	if !completed.ExpiresAt.Equal(repo.now.Add(30 * 24 * time.Hour)) {
		t.Fatalf("expires_at = %v", completed.ExpiresAt)
	}
	ok, err := svc.HasUsableHost(domainContext(), "app1", "api.example.com")
	if err != nil || !ok {
		t.Fatalf("usable host = %v / %v", ok, err)
	}
}

func TestAppDomainRejectsMismatchAndBadDomain(t *testing.T) {
	repo := newMemoryDomainRepo()
	svc, _ := newDomainService(t, repo, fakeFetcher{doc: domainverify.Document{
		Resource: "https://api.example.com/", IAMChallenge: "challenge-1",
	}})
	if _, err := svc.Start(domainContext(), "app1", "127.0.0.1"); err == nil {
		t.Fatal("IP domain must be rejected")
	}
	if _, err := svc.Start(domainContext(), "app1", "api.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Complete(domainContext(), "app1", "api.example.com"); err == nil {
		t.Fatal("trailing slash in resource must fail verification")
	}
	row, _ := repo.Get(domainContext(), "app1", "api.example.com")
	if row.Status != DomainPending {
		t.Fatalf("status after failed verification = %q", row.Status)
	}
}

func TestAppDomainLifecycleAndReverification(t *testing.T) {
	repo := newMemoryDomainRepo()
	svc, now := newDomainService(t, repo, fakeFetcher{doc: domainverify.Document{
		Resource: "https://api.example.com", IAMChallenge: "challenge-1",
	}})
	if _, err := svc.Start(domainContext(), "app1", "api.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Complete(domainContext(), "app1", "api.example.com"); err != nil {
		t.Fatal(err)
	}

	// 30 天后端点读取推进为 expired；仍在 7 天宽限期内可以继续登记。
	*now = repo.now.Add(30*24*time.Hour + time.Minute)
	status, err := svc.Status(domainContext(), "app1", "api.example.com")
	if err != nil || status.Status != DomainExpired {
		t.Fatalf("status after 30d = %+v / %v", status, err)
	}
	ok, err := svc.HasUsableHost(domainContext(), "app1", "api.example.com")
	if err != nil || !ok {
		t.Fatalf("grace period host = %v / %v", ok, err)
	}

	// 复验成功后重新回到 verified 并续期。
	if err := svc.ApplyLifecycle(domainContext(), 10); err != nil {
		t.Fatal(err)
	}
	status, err = svc.Status(domainContext(), "app1", "api.example.com")
	if err != nil || status.Status != DomainVerified {
		t.Fatalf("status after reverify = %+v / %v", status, err)
	}

	*now = now.Add(38 * 24 * time.Hour) // 复验后再过 30+7 天
	status, err = svc.Status(domainContext(), "app1", "api.example.com")
	if err != nil || status.Status != DomainSuspended {
		t.Fatalf("status after grace = %+v / %v", status, err)
	}
	ok, err = svc.HasUsableHost(domainContext(), "app1", "api.example.com")
	if err != nil || ok {
		t.Fatalf("suspended host must not be usable: %v / %v", ok, err)
	}
}

func TestAppDomainFetchFailureLeavesPending(t *testing.T) {
	repo := newMemoryDomainRepo()
	svc, _ := newDomainService(t, repo, fakeFetcher{err: errors.New("network down")})
	if _, err := svc.Start(domainContext(), "app1", "api.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Complete(domainContext(), "app1", "api.example.com"); err == nil {
		t.Fatal("fetch failure must fail verification")
	}
	row, _ := repo.Get(domainContext(), "app1", "api.example.com")
	if row.Status != DomainPending {
		t.Fatalf("status after fetch failure = %q", row.Status)
	}
}

func TestAppDomainMissingVerificationMapsToNotFound(t *testing.T) {
	svc, _ := newDomainService(t, newMemoryDomainRepo(), fakeFetcher{})
	for name, call := range map[string]func() error{
		"Status": func() error {
			_, err := svc.Status(domainContext(), "app1", "api.example.com")
			return err
		},
		"Complete": func() error {
			_, err := svc.Complete(domainContext(), "app1", "api.example.com")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := call()
			var apiErr *response.APIError
			if !errors.As(err, &apiErr) || apiErr.Code != response.CodeNotFound || apiErr.HTTPStatus != 404 {
				t.Fatalf("err = %v, want NOT_FOUND (404)", err)
			}
		})
	}
}
