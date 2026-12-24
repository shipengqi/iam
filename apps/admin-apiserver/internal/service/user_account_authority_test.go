package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/admincontract"
	"github.com/iam-platform/iam/packages/go/platform/response"
)

// fixedScopeResolver answers every semantic coordinate with one fixed scope and
// records the coordinates it was asked for. Recording matters: the account gate
// must ask the same question the authorize middleware asks, so a test can prove
// the coordinate comes from the contract declaration and not from a route
// template.
type fixedScopeResolver struct {
	scope datascope.Scope
	err   error
	calls []string
}

func (r *fixedScopeResolver) ResolveContext(_ context.Context, resource, action string) (datascope.Scope, error) {
	r.calls = append(r.calls, resource+":"+action)
	return r.scope, r.err
}

func (r *fixedScopeResolver) Resolve(ctx context.Context, _, resource, action string) (datascope.Scope, error) {
	return r.ResolveContext(ctx, resource, action)
}

func orgScopedResolver(orgID string) *fixedScopeResolver {
	return &fixedScopeResolver{scope: datascope.Scope{
		TenantID: "t_1", Orgs: map[string]bool{orgID: true},
	}}
}

func tenantWideResolver() *fixedScopeResolver {
	return &fixedScopeResolver{scope: datascope.Scope{
		TenantID: "t_1", TenantWide: true, Orgs: map[string]bool{},
	}}
}

func withScopeResolver(r service.ScopeResolver) userServiceOption {
	return func(deps *service.UserServiceDeps) { deps.AssignmentScope = r }
}

// accountCtx carries both the tenant and the acting administrator: a resend
// would otherwise fail for the missing actor before the gate is observable.
func accountCtx() context.Context {
	return domain.WithTenant(domain.WithUser(context.Background(), "u_admin"), "t_1")
}

// accountWrite is one management-session write against an existing shared
// account, keyed by the contract route that declares its authority.
type accountWrite struct {
	name    string
	routeID string
	run     func(*service.UserService, string) error
}

func accountWrites() []accountWrite {
	displayName := "新名字"
	newPassword := "N3w!Str0ngPass"
	return []accountWrite{
		{"updateUser", "updateUser", func(s *service.UserService, id string) error {
			_, err := s.Update(accountCtx(), id, service.UserUpdateInput{DisplayName: &displayName})
			return err
		}},
		{"setUserStatus", "setUserStatus", func(s *service.UserService, id string) error {
			_, err := s.SetStatus(accountCtx(), id, domain.AccountSuspended)
			return err
		}},
		{"unlockUser", "unlockUser", func(s *service.UserService, id string) error {
			_, err := s.Unlock(accountCtx(), id)
			return err
		}},
		{"deleteUser", "deleteUser", func(s *service.UserService, id string) error {
			return s.Delete(accountCtx(), id)
		}},
		{"changeUserPassword", "changeUserPassword", func(s *service.UserService, id string) error {
			return s.ChangePassword(accountCtx(), id, "Str0ng!Pass", newPassword)
		}},
		{"resetUserPassword", "resetUserPassword", func(s *service.UserService, id string) error {
			return s.ResetPassword(accountCtx(), id, newPassword)
		}},
		{"bindUserPhone", "bindUserPhone", func(s *service.UserService, id string) error {
			_, err := s.BindPhone(accountCtx(), id, "13900000009")
			return err
		}},
		{"bindUserEmail", "bindUserEmail", func(s *service.UserService, id string) error {
			_, err := s.BindEmail(accountCtx(), id, "new@example.com")
			return err
		}},
		{"logoutAllUser", "logoutAllUser", func(s *service.UserService, id string) error {
			return s.LogoutAll(accountCtx(), id)
		}},
		{"markUserEmailVerified", "markUserEmailVerified", func(s *service.UserService, id string) error {
			_, err := s.MarkEmailVerified(accountCtx(), id, "a@example.com")
			return err
		}},
		{"resendUserEmailVerification", "resendUserEmailVerification", func(s *service.UserService, id string) error {
			return s.ResendEmailVerification(accountCtx(), id)
		}},
		{"getUserOrgs", "getUserOrgs", func(s *service.UserService, id string) error {
			_, err := s.GetUserOrgs(accountCtx(), id)
			return err
		}},
	}
}

// seedAccount creates one active account whose credentials and lifecycle the
// tests try to change.
func seedAccount(t *testing.T, svc *service.UserService) *domain.User {
	t.Helper()
	u, err := svc.Create(accountCtx(), service.UserCreateInput{
		Phone: "13800000001", Email: "a@example.com", Password: "Str0ng!Pass",
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func assertForbidden(t *testing.T, err error) {
	t.Helper()
	var apiErr *response.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != response.CodeForbidden || apiErr.HTTPStatus != 403 {
		t.Fatalf("want 403 FORBIDDEN, got %v", err)
	}
}

// An administrator whose authority covers only one organization must not be
// able to change any shared account, even when the target is a member of that
// organization: the account's credentials and lifecycle are inherited by every
// other organization it belongs to.
func TestAccountWritesRequireTenantWideScope(t *testing.T) {
	for _, write := range accountWrites() {
		t.Run(write.name, func(t *testing.T) {
			resolver := orgScopedResolver("org_a")
			svc, ur, _ := newUserService(withScopeResolver(resolver))
			seed := seedAccount(t, svc)

			err := write.run(svc, seed.ID)
			assertForbidden(t, err)

			// 闸门必须在读目标之前收敛：账号一行都不能被改动。
			stored, getErr := ur.GetByID(accountCtx(), seed.ID)
			if getErr != nil {
				t.Fatalf("rejected write must not delete the account: %v", getErr)
			}
			if stored.Status != domain.AccountActive {
				t.Fatalf("status changed by rejected write: %q", stored.Status)
			}
			if stored.Email != "a@example.com" || stored.Phone != "13800000001" {
				t.Fatalf("identifiers changed by rejected write: %+v", stored)
			}
			if stored.EmailVerifiedAt != nil {
				t.Fatal("rejected write must not verify the email")
			}
			if !service.VerifyPassword("Str0ng!Pass", stored.PasswordHash) {
				t.Fatal("password changed by rejected write")
			}
			if stored.FailedCount != 0 || stored.LockedUntil != nil {
				t.Fatalf("lockout state changed by rejected write: %+v", stored)
			}
		})
	}
}

// The gate must ask the coordinate the contract declares for that route, so it
// cannot drift from the authorize middleware or from a renamed HTTP template.
func TestAccountWritesAskDeclaredRouteCoordinate(t *testing.T) {
	for _, write := range accountWrites() {
		t.Run(write.name, func(t *testing.T) {
			route, ok := admincontract.RouteByID(write.routeID)
			if !ok {
				t.Fatalf("route %q is not declared in admincontract", write.routeID)
			}
			if route.Perm.Resource == "" || route.Perm.Action == "" {
				t.Fatalf("route %q declares no permission coordinate", write.routeID)
			}

			resolver := tenantWideResolver()
			svc, _, _ := newUserService(withScopeResolver(resolver))
			seed := seedAccount(t, svc)
			resolver.calls = nil

			if err := write.run(svc, seed.ID); err != nil {
				t.Fatalf("tenant-wide authority must be accepted: %v", err)
			}
			want := route.Perm.Resource + ":" + route.Perm.Action
			if len(resolver.calls) == 0 || resolver.calls[0] != want {
				t.Fatalf("gate asked %v, want first call %q", resolver.calls, want)
			}
		})
	}
}

// Tenant-wide authority still performs the write; the gate must not become a
// blanket refusal.
func TestAccountWritesProceedWithTenantWideScope(t *testing.T) {
	for _, write := range accountWrites() {
		t.Run(write.name, func(t *testing.T) {
			svc, _, _ := newUserService(withScopeResolver(tenantWideResolver()))
			seed := seedAccount(t, svc)
			if err := write.run(svc, seed.ID); err != nil {
				t.Fatalf("tenant-wide write failed: %v", err)
			}
		})
	}
}

// An unresolvable scope is "cannot decide", not "allowed": the write is
// refused and the account is untouched.
func TestAccountWritesFailClosedWhenScopeUnavailable(t *testing.T) {
	for _, write := range accountWrites() {
		t.Run(write.name, func(t *testing.T) {
			resolver := tenantWideResolver()
			resolver.err = errors.New("policy store unavailable")
			svc, ur, _ := newUserService(withScopeResolver(resolver))
			seed := seedAccount(t, svc)

			err := write.run(svc, seed.ID)
			var apiErr *response.APIError
			if !errors.As(err, &apiErr) || apiErr.Code != response.CodeStateUnavailable || apiErr.HTTPStatus != 503 {
				t.Fatalf("want 503 STATE_UNAVAILABLE, got %v", err)
			}
			if _, getErr := ur.GetByID(accountCtx(), seed.ID); getErr != nil {
				t.Fatalf("account deleted while the scope was unavailable: %v", getErr)
			}
		})
	}
}

// The gate runs before the target is loaded, so an unauthorized caller cannot
// use the response to learn whether an id exists.
func TestAccountWritesRejectBeforeTargetLookup(t *testing.T) {
	for _, write := range accountWrites() {
		t.Run(write.name, func(t *testing.T) {
			svc, _, _ := newUserService(withScopeResolver(orgScopedResolver("org_a")))
			assertForbidden(t, write.run(svc, "u_does_not_exist"))
		})
	}
}

// SCIM provisioning keeps its own authority (SCIMProvisioner): the tenant-level
// Bearer token, not an RBAC subject. SCIMProvisioner must stay usable without a
// resolvable RBAC scope, while UserService stays strictly RBAC-gated.
func TestProvisioningWritesDoNotDependOnRBACScope(t *testing.T) {
	resolver := orgScopedResolver("org_a")
	svc, ur, _ := newUserService(withScopeResolver(resolver))
	seed := seedAccount(t, svc)
	prov := svc.SCIMProvisioner(repository.NewMemorySCIMGroupRepository(), repository.NewMemorySCIMUserExtRepository())

	displayName := "SCIM 同步"
	if _, err := prov.ReplaceUser(accountCtx(), seed.ID, service.UserReplaceInput{DisplayName: &displayName}); err != nil {
		t.Fatalf("SCIM replace must not be gated by RBAC scope: %v", err)
	}
	if err := prov.DeleteUser(accountCtx(), seed.ID, 0); err != nil {
		t.Fatalf("SCIM delete must not be gated by RBAC scope: %v", err)
	}
	if _, err := ur.GetByID(accountCtx(), seed.ID); err == nil {
		t.Fatal("SCIM delete should remove the account")
	}
}
