package service_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
)

// memoryAppRepo 是 AppRepository 的内存实现，只服务本文件的机器 subject 生命周期测试。
type memoryAppRepo struct {
	apps    map[string]*domain.App
	updates int
}

func newMemoryAppRepo(apps ...*domain.App) *memoryAppRepo {
	repo := &memoryAppRepo{apps: map[string]*domain.App{}}
	for _, app := range apps {
		repo.apps[app.ID] = app
	}
	return repo
}

func (r *memoryAppRepo) Create(_ context.Context, app *domain.App) error {
	r.apps[app.ID] = app
	return nil
}

func (r *memoryAppRepo) GetByID(_ context.Context, id string) (*domain.App, error) {
	app, ok := r.apps[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	return app, nil
}

func (r *memoryAppRepo) GetByClientID(_ context.Context, clientID string) (*domain.App, error) {
	for _, app := range r.apps {
		if app.ClientID == clientID {
			return app, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (r *memoryAppRepo) List(_ context.Context) ([]domain.App, error) {
	out := make([]domain.App, 0, len(r.apps))
	for _, app := range r.apps {
		out = append(out, *app)
	}
	return out, nil
}

func (r *memoryAppRepo) Update(_ context.Context, app *domain.App) error {
	r.apps[app.ID] = app
	r.updates++
	return nil
}

func (r *memoryAppRepo) Delete(_ context.Context, id string) error {
	delete(r.apps, id)
	return nil
}

func serviceAccountApp() *domain.App {
	return &domain.App{
		ID:                      "app_svc",
		TenantID:                "t_1",
		ClientID:                "billing-worker",
		Name:                    "billing worker",
		ClientType:              "confidential",
		TokenEndpointAuthMethod: "client_secret_basic",
		Status:                  "active",
		ServiceAccountID:        "svc_existing0000000000000000000000",
		RedirectURIs:            "[]",
		PostLogoutRedirectURIs:  "[]",
		GrantTypes:              `["client_credentials"]`,
		Scopes:                  `["billing.read"]`,
		ResourceAudiences:       `["iam-userinfo"]`,
		AllowedOrigins:          "[]",
	}
}

// ADMIN-08：编辑与机器身份无关的字段不得重新生成 svc_ subject，否则既有
// RBAC 绑定全部变成孤儿。
func TestAppUpdatePreservesServiceAccountID(t *testing.T) {
	repo := newMemoryAppRepo(serviceAccountApp())
	svc := service.NewAppService(repo)
	const original = "svc_existing0000000000000000000000"

	cases := []struct {
		name string
		in   service.AppUpdateInput
	}{
		{"rename", service.AppUpdateInput{Name: "billing worker v2"}},
		{"scopes", service.AppUpdateInput{Scopes: []string{"billing.write"}}},
		{"status", service.AppUpdateInput{Status: "disabled"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app, err := svc.Update(context.Background(), "app_svc", tc.in)
			if err != nil {
				t.Fatalf("update failed: %v", err)
			}
			if app.ServiceAccountID != original {
				t.Fatalf("service_account_id changed on %s: got %q want %q", tc.name, app.ServiceAccountID, original)
			}
			if stored := repo.apps["app_svc"].ServiceAccountID; stored != original {
				t.Fatalf("stored service_account_id changed on %s: got %q want %q", tc.name, stored, original)
			}
		})
	}
	if repo.updates != len(cases) {
		t.Fatalf("expected %d persisted updates, got %d", len(cases), repo.updates)
	}
}

// 连续多次编辑后机器 subject 仍必须稳定（同一 svc_ 身份，不是每次新生成）。
func TestAppUpdateServiceAccountIDStableAcrossRepeatedUpdates(t *testing.T) {
	repo := newMemoryAppRepo(serviceAccountApp())
	svc := service.NewAppService(repo)
	const original = "svc_existing0000000000000000000000"

	for i := 0; i < 3; i++ {
		app, err := svc.Update(context.Background(), "app_svc", service.AppUpdateInput{Name: "billing worker " + string(rune('a'+i))})
		if err != nil {
			t.Fatalf("update %d failed: %v", i, err)
		}
		if app.ServiceAccountID != original {
			t.Fatalf("update %d regenerated service_account_id: got %q want %q", i, app.ServiceAccountID, original)
		}
	}
}

// 退出 client_credentials 时必须清空机器 subject，旧 svc_ 身份立即失效。
func TestAppUpdateClearsServiceAccountIDWhenLeavingServiceAccount(t *testing.T) {
	repo := newMemoryAppRepo(serviceAccountApp())
	svc := service.NewAppService(repo)

	app, err := svc.Update(context.Background(), "app_svc", service.AppUpdateInput{
		ClientType:              "public",
		TokenEndpointAuthMethod: "none",
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		RedirectURIs:            []string{"https://example.test/cb"},
		Scopes:                  []string{"openid", "profile"},
	})
	if err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if app.ServiceAccountID != "" {
		t.Fatalf("leaving client_credentials must clear service_account_id, got %q", app.ServiceAccountID)
	}
	if stored := repo.apps["app_svc"].ServiceAccountID; stored != "" {
		t.Fatalf("stored service_account_id not cleared: %q", stored)
	}
}

// 从普通应用切换到机器身份时必须生成新的 svc_ subject。
func TestAppUpdateGeneratesServiceAccountIDWhenEnteringServiceAccount(t *testing.T) {
	repo := newMemoryAppRepo(&domain.App{
		ID:                      "app_web",
		TenantID:                "t_1",
		ClientID:                "browser-app",
		Name:                    "browser app",
		ClientType:              "public",
		TokenEndpointAuthMethod: "none",
		Status:                  "active",
		RedirectURIs:            `["https://example.test/cb"]`,
		PostLogoutRedirectURIs:  "[]",
		GrantTypes:              `["authorization_code","refresh_token"]`,
		Scopes:                  `["openid","profile"]`,
		ResourceAudiences:       `["iam-userinfo"]`,
		AllowedOrigins:          "[]",
	})
	svc := service.NewAppService(repo)

	app, err := svc.Update(context.Background(), "app_web", service.AppUpdateInput{
		ClientType:              "confidential",
		TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes:              []string{"client_credentials"},
		Scopes:                  []string{"billing.read"},
	})
	if err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !strings.HasPrefix(app.ServiceAccountID, "svc_") || app.ServiceAccountID == "svc_" {
		t.Fatalf("entering client_credentials must mint a svc_ subject, got %q", app.ServiceAccountID)
	}
}

// Create 仍必须为机器应用生成 svc_ subject，普通应用保持为空。
func TestAppCreateServiceAccountID(t *testing.T) {
	ctx := domain.WithTenant(context.Background(), "t_1")

	repo := newMemoryAppRepo()
	svc := service.NewAppService(repo)
	_, machine, err := svc.Create(ctx, service.AppCreateInput{
		Name:                    "billing worker",
		ClientID:                "billing-worker",
		ClientType:              "confidential",
		TokenEndpointAuthMethod: "client_secret_basic",
		GrantTypes:              []string{"client_credentials"},
		Scopes:                  []string{"billing.read"},
	})
	if err != nil {
		t.Fatalf("create machine app failed: %v", err)
	}
	if !strings.HasPrefix(machine.ServiceAccountID, "svc_") || machine.ServiceAccountID == "svc_" {
		t.Fatalf("machine app must receive a svc_ subject, got %q", machine.ServiceAccountID)
	}

	repo = newMemoryAppRepo()
	svc = service.NewAppService(repo)
	_, browser, err := svc.Create(ctx, service.AppCreateInput{
		Name:         "browser app",
		ClientID:     "browser-app",
		ClientType:   "public",
		RedirectURIs: []string{"https://example.test/cb"},
	})
	if err != nil {
		t.Fatalf("create browser app failed: %v", err)
	}
	if browser.ServiceAccountID != "" {
		t.Fatalf("non-machine app must not receive a subject, got %q", browser.ServiceAccountID)
	}
}
