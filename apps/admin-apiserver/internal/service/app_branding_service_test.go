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
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

type fakeAppBrandingRepo struct {
	row domain.AppBranding
	// raceOnce 让第一次发布模拟「另一名管理员先发布了」：代次被推进后返回冲突。
	raceOnce bool
	// always 让每次发布都返回冲突，用于验证冲突不可消解时的错误码。
	always bool
}

func (f *fakeAppBrandingRepo) Get(_ context.Context, tenantID, appID string) (*domain.AppBranding, error) {
	row := f.row
	row.TenantID, row.AppID = tenantID, appID
	return &row, nil
}
func (f *fakeAppBrandingRepo) SaveDraft(_ context.Context, _, _, config string) error {
	f.row.DraftJSON = config
	f.row.DraftVersion++
	return nil
}
func (f *fakeAppBrandingRepo) Publish(_ context.Context, _, _, config string, expectedVersion, version int, at time.Time) error {
	if f.always || f.raceOnce {
		f.raceOnce = false
		// 并发的另一次发布已经提交：存储代次推进，本次期望代次因此过期。
		f.row.Version = expectedVersion + 1
		f.row.PublishedAt = &at
		return repository.ErrVersionConflict
	}
	if expectedVersion != f.row.Version {
		return repository.ErrVersionConflict
	}
	f.row.ConfigJSON = config
	f.row.Version = version
	f.row.PublishedAt = &at
	return nil
}

type fakeAppOwner struct{ exists bool }

func (f fakeAppOwner) AppExists(context.Context, string, string) (bool, error) { return f.exists, nil }

type fakeAppBrandingRecorder struct {
	actions []string
	err     error
}

func (r *fakeAppBrandingRecorder) Record(
	_ context.Context, action string, _ []string, fn func(context.Context) error,
) error {
	if r.err != nil {
		return r.err
	}
	r.actions = append(r.actions, action)
	return fn(context.Background())
}

func newAppBrandingService(exists bool) (
	*service.AppBrandingService, *fakeAppBrandingRepo, *fakeAppBrandingRecorder,
) {
	repo := &fakeAppBrandingRepo{row: domain.AppBranding{Version: 1}}
	recorder := &fakeAppBrandingRecorder{}
	brand := tenantbranding.Default("t1")
	brand.ProductName = "Tenant Product"
	brand.OrganizationName = "Tenant Org"
	svc := service.NewAppBrandingService(repo, fakeAppOwner{exists: exists},
		tenantbranding.StaticReader{Config: brand}, recorder)
	return svc, repo, recorder
}

func TestAppBrandingOwnershipAndEmptyDraft(t *testing.T) {
	svc, _, _ := newAppBrandingService(false)
	_, err := svc.Get(context.Background(), "t1", "foreign-app")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeNotFound {
		t.Fatalf("foreign app error = %v", err)
	}
	_, err = svc.SaveDraft(context.Background(), "t1", "foreign-app", []byte(`{}`))
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeNotFound {
		t.Fatalf("foreign app save error = %v", err)
	}

	svc, _, recorder := newAppBrandingService(true)
	_, err = svc.Publish(context.Background(), "t1", "app1")
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeConflict ||
		!strings.Contains(err.Error(), "no branding draft to publish") {
		t.Fatalf("publish without draft = %v", err)
	}
	if len(recorder.actions) != 0 {
		t.Fatalf("rejected publish must not record: %v", recorder.actions)
	}
}

func TestAppBrandingDraftAndPublishSemantics(t *testing.T) {
	svc, repo, recorder := newAppBrandingService(true)
	view, err := svc.SaveDraft(context.Background(), "t1", "app1",
		[]byte(`{"productName":"Acme CRM","primaryColor":"#0A84FF"}`))
	if err != nil {
		t.Fatal(err)
	}
	if view.Overlay.ProductName != "Acme CRM" || view.DraftVersion != 1 {
		t.Fatalf("saved view = %+v", view)
	}
	if view.Resolved.ProductName != "Acme CRM" || view.Resolved.OrganizationName != "Tenant Org" {
		t.Fatalf("preview = %+v", view.Resolved)
	}
	// 草稿写入不能改动已发布列。
	if repo.row.ConfigJSON != "" || repo.row.PublishedAt != nil {
		t.Fatalf("draft touched published columns: %+v", repo.row)
	}

	published, err := svc.Publish(context.Background(), "t1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if repo.row.Version != 1 || published.PublishedAt == "" {
		t.Fatalf("first publish = %+v, row = %+v", published, repo.row)
	}
	if repo.row.ConfigJSON == "" || repo.row.PublishedAt == nil {
		t.Fatalf("publish did not promote draft: %+v", repo.row)
	}
	if len(recorder.actions) != 2 || recorder.actions[0] != "app_branding.draft_saved" ||
		recorder.actions[1] != "app_branding.publish" {
		t.Fatalf("audit actions = %v", recorder.actions)
	}
}

func TestAppBrandingPublishEmptyOverlayRestoresTenant(t *testing.T) {
	svc, repo, _ := newAppBrandingService(true)
	repo.row.DraftJSON = `{}`
	repo.row.ConfigJSON = `{"productName":"Old App Brand"}`
	now := time.Now().UTC()
	repo.row.PublishedAt = &now
	view, err := svc.Publish(context.Background(), "t1", "app1")
	if err != nil {
		t.Fatal(err)
	}
	if view.Resolved.ProductName != "Tenant Product" || view.Resolved.OrganizationName != "Tenant Org" {
		t.Fatalf("empty publish must fall back to tenant: %+v", view.Resolved)
	}
	if repo.row.ConfigJSON != "{}" || repo.row.Version != 2 {
		t.Fatalf("publish row = %+v", repo.row)
	}
}

func TestAppBrandingRecorderFailureAbortsWrite(t *testing.T) {
	svc, repo, recorder := newAppBrandingService(true)
	recorder.err = errors.New("audit unavailable")
	_, err := svc.SaveDraft(context.Background(), "t1", "app1", []byte(`{"productName":"Acme"}`))
	if err == nil || repo.row.DraftJSON != "" {
		t.Fatalf("failed audit must abort write: err=%v row=%+v", err, repo.row)
	}
}

// TestAppBrandingPublishRetriesAfterConcurrentPublish 守护 ADMIN-19：
// 应用品牌发布同样以期望代次做 CAS，冲突后重读再发布。
func TestAppBrandingPublishRetriesAfterConcurrentPublish(t *testing.T) {
	svc, repo, _ := newAppBrandingService(true)
	if _, err := svc.SaveDraft(context.Background(), "t1", "app1", []byte(`{"productName":"并发"}`)); err != nil {
		t.Fatal(err)
	}
	repo.raceOnce = true

	if _, err := svc.Publish(context.Background(), "t1", "app1"); err != nil {
		t.Fatal(err)
	}
	if repo.row.Version != 3 {
		t.Fatalf("published version = %d, want 3 after retry", repo.row.Version)
	}
	if !strings.Contains(repo.row.ConfigJSON, "并发") {
		t.Fatalf("stored overlay = %s", repo.row.ConfigJSON)
	}
}

// TestAppBrandingPublishSurfacesUnresolvedConflict 守护 ADMIN-19：
// 冲突不可消解时返回 409，不能假装发布成功。
func TestAppBrandingPublishSurfacesUnresolvedConflict(t *testing.T) {
	svc, repo, _ := newAppBrandingService(true)
	if _, err := svc.SaveDraft(context.Background(), "t1", "app1", []byte(`{"productName":"冲突"}`)); err != nil {
		t.Fatal(err)
	}
	repo.always = true

	_, err := svc.Publish(context.Background(), "t1", "app1")
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeConflict {
		t.Fatalf("err = %v, want conflict", err)
	}
}
