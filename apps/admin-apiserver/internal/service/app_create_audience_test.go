package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

func publicAppInput(audiences []string) service.AppCreateInput {
	return service.AppCreateInput{
		Name: "orders app", ClientID: "orders-app",
		ClientType:        "public",
		RedirectURIs:      []string{"https://app.example.com/cb"},
		GrantTypes:        []string{"authorization_code"},
		ResourceAudiences: audiences,
	}
}

// ADMIN-22：创建时还没有 appID，自定义 audience 无法证明域名归属。必须在
// 触碰域名验证（需要租户/app 上下文）前以 400 拒绝，不能退化成 503。
func TestAppCreateRejectsCustomResourceAudiencesWith400(t *testing.T) {
	repo := newMemoryAppRepo()
	// 若 Create 真去查询域名状态，这个替身会模拟无租户上下文错误并导致 503。
	domains := fakeVerifiedDomains{err: errors.New("tenant context missing")}
	svc := service.NewAppService(repo, domains)
	ctx := domain.WithTenant(context.Background(), "t_1")

	_, _, err := svc.Create(ctx, publicAppInput([]string{"https://api.example.com/v1"}))
	if err == nil {
		t.Fatal("custom resource_audiences on create must be rejected")
	}
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation || apiErr.HTTPStatus != 400 {
		t.Fatalf("err = %v, want 400 VALIDATION_ERROR", err)
	}
	if len(repo.apps) != 0 {
		t.Fatalf("rejected create must not persist an app: %+v", repo.apps)
	}

	// 内置 audience 不需要域名验证，创建仍然成功。
	secret, app, err := svc.Create(ctx, publicAppInput([]string{"iam-userinfo"}))
	if err != nil {
		t.Fatalf("builtin audience create failed: %v", err)
	}
	if secret != "" || app == nil || app.ClientID != "orders-app" {
		t.Fatalf("unexpected created app: secret=%q app=%+v", secret, app)
	}
}
