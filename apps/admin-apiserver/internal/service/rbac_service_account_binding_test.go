package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// stubServiceAccounts 是绑定校验对机器主体的最小依赖替身。
type stubServiceAccounts struct {
	apps map[string]*domain.App
	err  error
}

func (s stubServiceAccounts) GetByServiceAccountID(_ context.Context, subject string) (*domain.App, error) {
	if s.err != nil {
		return nil, s.err
	}
	app, ok := s.apps[subject]
	if !ok {
		return nil, repository.ErrNotFound
	}
	clone := *app
	return &clone, nil
}

func svcBindingFixture(t *testing.T) (*service.RBACAdminService, *stubRBACRepo) {
	t.Helper()
	svc, rbac, _, _ := bindingFixture(t)
	rbac.roles["rt"] = &domain.Role{ID: "rt", TenantID: "t_1", Code: "machine", ScopeType: domain.ScopeTenant}
	svc.WithServiceAccounts(stubServiceAccounts{apps: map[string]*domain.App{
		"svc_1": {ID: "app_1", TenantID: "t_1", Name: "billing worker", GrantTypes: `["client_credentials"]`, ServiceAccountID: "svc_1"},
		"svc_2": {ID: "app_2", TenantID: "t_2", Name: "other tenant", GrantTypes: `["client_credentials"]`, ServiceAccountID: "svc_2"},
		"svc_3": {ID: "app_3", TenantID: "t_1", Name: "browser app", GrantTypes: `["authorization_code"]`, ServiceAccountID: "svc_3"},
	}})
	return svc, rbac
}

func TestCreateBindingAcceptsServiceAccountSubject(t *testing.T) {
	svc, rbac := svcBindingFixture(t)
	got, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "svc_1", RoleID: "rt"})
	if err != nil {
		t.Fatalf("service account binding must be accepted: %v", err)
	}
	if got.UserID != "svc_1" || got.TenantID != "t_1" || got.OrgID != "" || got.Inherit {
		t.Fatalf("service account grant must stay tenant-wide and independent: %+v", got)
	}
	if len(rbac.created) != 1 {
		t.Fatalf("expected exactly one binding, got %d", len(rbac.created))
	}
}

func TestCreateBindingRejectsServiceAccountMisuse(t *testing.T) {
	cases := []struct {
		name string
		in   service.BindingInput
		want error
	}{
		{
			// 机器主体没有成员生命周期，组织级授权无法绑定来源关系。
			name: "organization scope",
			in:   service.BindingInput{UserID: "svc_1", RoleID: "r1", OrgID: "o1"},
			want: nil,
		},
		{
			name: "inherited grant",
			in:   service.BindingInput{UserID: "svc_1", RoleID: "r1", OrgID: "o1", Inherit: true},
			want: nil,
		},
		{
			// 跨租户 app 不能被绑进本租户。
			name: "cross tenant service account",
			in:   service.BindingInput{UserID: "svc_2", RoleID: "rt"},
			want: repository.ErrNotFound,
		},
		{
			// 非 client_credentials app 的 subject 不是机器主体。
			name: "non service account app",
			in:   service.BindingInput{UserID: "svc_3", RoleID: "rt"},
			want: repository.ErrNotFound,
		},
		{
			name: "unknown service account",
			in:   service.BindingInput{UserID: "svc_missing", RoleID: "rt"},
			want: repository.ErrNotFound,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, rbac := svcBindingFixture(t)
			_, err := svc.CreateBinding(bindingCtx(), tc.in)
			if err == nil {
				t.Fatal("binding must be rejected")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if tc.want == nil {
				var apiErr *response.APIError
				if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
					t.Fatalf("misuse must be a validation error, got %v", err)
				}
			}
			if len(rbac.created) != 0 {
				t.Fatalf("rejected binding must not be written, got %d", len(rbac.created))
			}
		})
	}
}

// 未注入机器主体查询时必须 fail-closed，不能退化成「跳过校验直接写入」。
func TestCreateBindingWithoutServiceAccountLookupFailsClosed(t *testing.T) {
	svc, rbac, _, _ := bindingFixture(t)
	rbac.roles["rt"] = &domain.Role{ID: "rt", TenantID: "t_1", Code: "machine", ScopeType: domain.ScopeTenant}
	_, err := svc.CreateBinding(bindingCtx(), service.BindingInput{UserID: "svc_1", RoleID: "rt"})
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeValidation {
		t.Fatalf("missing lookup must be a validation error, got %v", err)
	}
	if len(rbac.created) != 0 {
		t.Fatalf("no binding should be created, got %d", len(rbac.created))
	}
}
