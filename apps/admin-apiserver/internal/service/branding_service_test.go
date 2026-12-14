package service_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"github.com/iam-platform/iam/packages/go/platform/tenantbranding"
)

type fakeBrandingRepo struct {
	row domain.TenantBranding
	// raceOnce 让第一次发布模拟「另一名管理员先发布了」：代次被推进后返回冲突。
	raceOnce bool
	// always 让每次发布都返回冲突，用于验证冲突不可消解时的错误码。
	always bool
}

func (f *fakeBrandingRepo) Get(_ context.Context, tenantID string) (*domain.TenantBranding, error) {
	row := f.row
	row.TenantID = tenantID
	return &row, nil
}

func (f *fakeBrandingRepo) SaveDraft(_ context.Context, tenantID, config string) error {
	f.row.TenantID = tenantID
	f.row.DraftJSON = config
	f.row.DraftVersion++
	return nil
}

func (f *fakeBrandingRepo) Publish(_ context.Context, tenantID, config string, expectedVersion, version int, at time.Time) error {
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
	f.row.TenantID = tenantID
	f.row.ConfigJSON = config
	f.row.Version = version
	f.row.PublishedAt = &at
	return nil
}

type recordingBrandingRecorder struct {
	actions []string
}

func (r *recordingBrandingRecorder) Record(_ context.Context, action string, _ []string, fn func(context.Context) error) error {
	r.actions = append(r.actions, action)
	return fn(context.Background())
}

func newBrandingService() (*service.BrandingService, *fakeBrandingRepo, *recordingBrandingRecorder) {
	repo := &fakeBrandingRepo{row: domain.TenantBranding{Version: 1}}
	recorder := &recordingBrandingRecorder{}
	return service.NewBrandingService(repo, recorder), repo, recorder
}

func TestBrandingGetFallsBackToDefaultAndPublished(t *testing.T) {
	svc, repo, _ := newBrandingService()
	view, err := svc.Get(context.Background(), "t1")
	if err != nil || view.ProductName != "Workforce ID" || view.TenantID != "t1" {
		t.Fatalf("default view = %+v, err = %v", view, err)
	}
	repo.row.ConfigJSON = `{"tenantId":"other","productName":"Published","primaryColor":"#112233"}`
	view, err = svc.Get(context.Background(), "t1")
	if err != nil || view.ProductName != "Published" || view.TenantID != "t1" || view.PrimaryColor != "#112233" {
		t.Fatalf("published fallback = %+v, err = %v", view, err)
	}
	// 草稿优先于已发布配置。
	repo.row.DraftJSON = `{"productName":"Draft"}`
	view, err = svc.Get(context.Background(), "t1")
	if err != nil || view.ProductName != "Draft" {
		t.Fatalf("draft view = %+v, err = %v", view, err)
	}
}

// TestAdminBrandingDefaultsComeFromModule 是三份默认值的漂移测试：管理端
// 首屏、公开端点与邮件必须逐字段一致，任何一侧自带字面量都会在这里失败。
func TestAdminBrandingDefaultsComeFromModule(t *testing.T) {
	svc, _, _ := newBrandingService()
	view, err := svc.Get(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	want := tenantbranding.Default("t1")
	if view.ProductName != want.ProductName || view.OrganizationName != want.OrganizationName ||
		view.Copyright != want.Copyright || view.PrimaryColor != want.PrimaryColor ||
		view.TenantID != want.TenantID {
		t.Fatalf("admin default = %+v, module default = %+v", view.Config, want)
	}
}

func TestBrandingSaveDraftValidatesWire(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		body string
	}{
		{"unknown field", `{"surprise":1}`},
		{"bad color", `{"primaryColor":"red"}`},
		{"unsafe logo", `{"logoUrl":"javascript:alert(1)"}`},
		{"protocol relative logo", `{"logoUrl":"//evil.example/x.png"}`},
		{"cross tenant", `{"tenantId":"t2"}`},
		{"wrong type", `{"productName":42}`},
		{"unknown login field", `{"login":{"showBanner":true}}`},
		{"bad boolean", `{"login":{"showRegister":"yes"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _ := newBrandingService()
			_, err := svc.SaveDraft(ctx, "t1", []byte(tc.body))
			apiErr, ok := err.(*response.APIError)
			if !ok || apiErr.Code != response.CodeValidation {
				t.Fatalf("err = %v, want validation error", err)
			}
		})
	}
}

func TestBrandingSaveDraftKeepsFalseAndNormalizes(t *testing.T) {
	svc, repo, recorder := newBrandingService()
	body := []byte(`{"tenantId":"t1","productName":"Acme","organizationName":"Acme Ltd",` +
		`"copyright":"© Acme","primaryColor":"#AABBCC","logoUrl":"/logo.svg",` +
		`"faviconUrl":"https://cdn.example/favicon.ico","locale":["zh-CN","en-US"],` +
		`"login":{"showRegister":false,"showForgotPassword":true}}`)
	view, err := svc.SaveDraft(context.Background(), "t1", body)
	if err != nil {
		t.Fatal(err)
	}
	if view.DraftVersion != 1 || view.Login == nil || view.Login.ShowRegister == nil || *view.Login.ShowRegister {
		t.Fatalf("view = %+v, want draft v1 with explicit false", view)
	}
	var stored map[string]any
	if err := json.Unmarshal([]byte(repo.row.DraftJSON), &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["draftVersion"]; ok {
		t.Fatalf("persisted config leaked management metadata: %s", repo.row.DraftJSON)
	}
	login, ok := stored["login"].(map[string]any)
	if !ok || login["showRegister"] != false {
		t.Fatalf("persisted login = %v", stored["login"])
	}
	if len(recorder.actions) != 1 || recorder.actions[0] != "branding.draft_saved" {
		t.Fatalf("actions = %v", recorder.actions)
	}
	if strings.Contains(repo.row.ConfigJSON, "Acme") {
		t.Fatal("saving a draft must not touch the published config")
	}
}

func TestBrandingPublishPromotesDraftWithoutPolicyVersion(t *testing.T) {
	svc, repo, recorder := newBrandingService()
	if _, err := svc.Publish(context.Background(), "t1"); err == nil {
		t.Fatal("publishing without a draft must fail")
	} else if apiErr, ok := err.(*response.APIError); !ok || apiErr.Code != response.CodeConflict {
		t.Fatalf("err = %v, want conflict", err)
	}

	if _, err := svc.SaveDraft(context.Background(), "t1", []byte(`{"productName":"First"}`)); err != nil {
		t.Fatal(err)
	}
	view, err := svc.Publish(context.Background(), "t1")
	if err != nil || repo.row.Version != 1 || view.PublishedAt == "" {
		t.Fatalf("first publish = %+v row = %+v err = %v", view, repo.row, err)
	}
	if !strings.Contains(repo.row.ConfigJSON, "First") {
		t.Fatalf("published config = %s", repo.row.ConfigJSON)
	}

	if _, err := svc.SaveDraft(context.Background(), "t1", []byte(`{"productName":"Second"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Publish(context.Background(), "t1"); err != nil || repo.row.Version != 2 {
		t.Fatalf("second publish version = %d, err = %v", repo.row.Version, err)
	}
	if repo.row.DraftVersion != 2 {
		t.Fatalf("draft version was reset: %d", repo.row.DraftVersion)
	}
	for _, action := range recorder.actions {
		if action == "policy.changed" || strings.Contains(action, "policy") {
			t.Fatalf("branding must not advance policy version: %s", action)
		}
	}
	if len(recorder.actions) != 4 || recorder.actions[1] != "branding.publish" || recorder.actions[3] != "branding.publish" {
		t.Fatalf("actions = %v", recorder.actions)
	}
}

// TestBrandingPublishRetriesAfterConcurrentPublish 守护 ADMIN-19：
// 发布版本号在事务外算出，写入时必须核对期望代次；冲突后重读草稿与代次，
// 不能把并发发布覆盖掉。
func TestBrandingPublishRetriesAfterConcurrentPublish(t *testing.T) {
	svc, repo, _ := newBrandingService()
	if _, err := svc.SaveDraft(context.Background(), "t1", []byte(`{"productName":"并发"}`)); err != nil {
		t.Fatal(err)
	}
	repo.raceOnce = true

	view, err := svc.Publish(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	// 重读后看到并发发布已经把版本推到 2，本次发布因此是第 3 版。
	if repo.row.Version != 3 {
		t.Fatalf("published version = %d, want 3 after retry", repo.row.Version)
	}
	if view.PublishedAt == "" || !strings.Contains(repo.row.ConfigJSON, "并发") {
		t.Fatalf("view = %+v, stored = %s", view, repo.row.ConfigJSON)
	}
}

// TestBrandingPublishSurfacesUnresolvedConflict 守护 ADMIN-19：
// 冲突不可消解时返回 409，不能假装发布成功。
func TestBrandingPublishSurfacesUnresolvedConflict(t *testing.T) {
	svc, repo, _ := newBrandingService()
	if _, err := svc.SaveDraft(context.Background(), "t1", []byte(`{"productName":"冲突"}`)); err != nil {
		t.Fatal(err)
	}
	repo.always = true

	_, err := svc.Publish(context.Background(), "t1")
	apiErr, ok := err.(*response.APIError)
	if !ok || apiErr.Code != response.CodeConflict {
		t.Fatalf("err = %v, want conflict", err)
	}
}
