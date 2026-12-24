package service_test

import (
	"context"
	"errors"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/response"
	"strings"
	"testing"
)

type changingTenantConfigs struct {
	cfg  domain.TenantConfig
	err  error
	seen []string
}

func (c *changingTenantConfigs) GetConfig(_ context.Context, tenantID string) (*domain.TenantConfig, error) {
	c.seen = append(c.seen, tenantID)
	return &c.cfg, c.err
}

func TestManagementPasswordWritesUseCurrentTenantPolicy(t *testing.T) {
	for _, operation := range []string{"create", "change", "reset", "scim-replace"} {
		t.Run(operation, func(t *testing.T) {
			repo := repository.NewMemoryUserRepository()
			policies := &changingTenantConfigs{cfg: domain.DefaultTenantConfig()}
			deps := testsupport.UserServiceDeps(repo, repository.NewMemoryOrgRepository(), policies, testsupport.NewMemberStore(repo))
			svc := service.NewUserService(deps)
			prov := svc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository())
			u, err := svc.Create(userCtx(), service.UserCreateInput{Email: "old@example.com", Password: "OldStr0ng!Password"})
			if err != nil {
				t.Fatal(err)
			}
			write := func() error {
				password := "Abcd1!xy"
				switch operation {
				case "create":
					_, err := svc.Create(userCtx(), service.UserCreateInput{Email: "new@example.com", Password: password})
					return err
				case "change":
					return svc.ChangePassword(userCtx(), u.ID, "OldStr0ng!Password", password)
				case "reset":
					return svc.ResetPassword(userCtx(), u.ID, password)
				default:
					_, err := prov.ReplaceUser(userCtx(), u.ID, service.UserReplaceInput{Password: &password})
					return err
				}
			}
			policies.cfg.Password.MinLength = 12
			for _, tc := range []struct {
				name   string
				err    error
				status int
			}{
				{"stricter-policy", nil, 400}, {"policy-read-failure", errors.New("database-secret-error"), 503},
			} {
				t.Run(tc.name, func(t *testing.T) {
					policies.err = tc.err
					err := write()
					var apiErr *response.APIError
					if !errors.As(err, &apiErr) || apiErr.HTTPStatus != tc.status {
						t.Fatalf("want %d, got %v", tc.status, err)
					}
					if strings.Contains(err.Error(), "database-secret-error") {
						t.Fatal("backend error leaked")
					}
					stored, err := repo.GetByID(userCtx(), u.ID)
					if err != nil || stored.PasswordHash != u.PasswordHash {
						t.Fatal("rejected write changed credentials")
					}
				})
			}
			for _, id := range policies.seen {
				if id != "t_1" {
					t.Fatalf("wrong target tenant: %s", id)
				}
			}
		})
	}
}

func TestManagementPasswordWriteWithoutPolicySourceFailsClosed(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("missing tenant policy source must be a composition error")
		}
	}()
	repo := repository.NewMemoryUserRepository()
	deps := testsupport.UserServiceDeps(repo, repository.NewMemoryOrgRepository(), nil, testsupport.NewMemberStore(repo))
	_ = service.NewUserService(deps)
}
