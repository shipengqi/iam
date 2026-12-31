package handler_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/datascope"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	"github.com/iam-platform/iam/packages/go/platform/passwordhash"
)

// orgOnlyScope is the authoritative scope of an administrator who manages a
// single organization. It deliberately answers every coordinate with the same
// organization so the test can only pass because of the target check, not
// because a permission happens to be missing.
type orgOnlyScope struct{ orgs map[string]bool }

func (s orgOnlyScope) ResolveContext(_ context.Context, _, _ string) (datascope.Scope, error) {
	return datascope.Scope{TenantID: "t_scope", Orgs: s.orgs}, nil
}

func (s orgOnlyScope) Resolve(ctx context.Context, _, _, _ string) (datascope.Scope, error) {
	return s.ResolveContext(ctx, "", "")
}

func doJSONWithOrg(t *testing.T, h http.Handler, method, path, body, tenantID, orgID string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body == "" {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader([]byte(body))
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if tenantID != "" {
		req.Header.Set("X-Tenant-ID", tenantID)
	}
	if orgID != "" {
		req.Header.Set("X-Org-ID", orgID)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

// ADMIN-04: an administrator whose authority covers only Org A must not be able
// to reach a user who lives in Org B, no matter which account-level endpoint is
// used. Before the fix, X-Org-ID selected a scope the middleware accepted while
// the service loaded any user id in the tenant, so every endpoint below was a
// full account takeover primitive.
func TestOrgScopedAdminCannotTakeOverForeignUser(t *testing.T) {
	orgRepo := repository.NewMemoryOrgRepository()
	userRepo := repository.NewMemoryUserRepository()
	hash, err := passwordhash.Default().Hash("V1ctimPass!")
	if err != nil {
		t.Fatal(err)
	}
	target := &domain.User{
		ID: "u-orgb", TenantID: "t_scope", Username: "bob", Email: "bob@b.example",
		Phone: "13800000002", PasswordHash: hash, Status: domain.AccountActive, Version: 1,
	}
	if err := userRepo.Create(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	svc := newUserSvcForTest(userRepo, orgRepo, func(deps *service.UserServiceDeps) {
		deps.AssignmentScope = orgOnlyScope{orgs: map[string]bool{"org_a": true}}
	})
	deps := fullRouterDeps(nil, nil, svc, orgRepo, userRepo)
	deps.MemberSvc = service.NewMemberService(testsupport.NewMemberStore(userRepo), orgOnlyScope{orgs: map[string]bool{"org_a": true}}, testsupport.NoopLockouts{})
	r := handler.NewRouter(deps)

	attempts := []struct {
		name, method, path, body string
	}{
		{"update profile", "PATCH", "/api/v1/users/u-orgb", `{"display_name":"pwned"}`},
		{"suspend", "PATCH", "/api/v1/users/u-orgb/status", `{"status":"suspended"}`},
		{"reset password", "POST", "/api/v1/users/u-orgb/reset-password", `{"new_password":"Pwn3d!Passw0rd"}`},
		{"change password", "POST", "/api/v1/users/u-orgb/password", `{"old_password":"V1ctimPass!","new_password":"Pwn3d!Passw0rd"}`},
		{"rebind email", "PATCH", "/api/v1/users/u-orgb/email", `{"email":"attacker@evil.test"}`},
		{"rebind phone", "PATCH", "/api/v1/users/u-orgb/phone", `{"phone":"13900000000"}`},
		{"verify email", "POST", "/api/v1/users/u-orgb/email-verification/confirm", `{"email":"bob@b.example"}`},
		{"logout all", "POST", "/api/v1/users/u-orgb/logout-all", ""},
		{"unlock", "POST", "/api/v1/users/u-orgb/unlock", ""},
		{"delete", "DELETE", "/api/v1/users/u-orgb", ""},
		{"read orgs", "GET", "/api/v1/users/u-orgb/orgs", ""},
	}
	for _, attempt := range attempts {
		t.Run(attempt.name, func(t *testing.T) {
			w := doJSONWithOrg(t, r, attempt.method, attempt.path, attempt.body, "t_scope", "org_a")
			if w.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
			}
		})
	}

	stored, err := userRepo.GetByID(context.Background(), "u-orgb")
	if err != nil {
		t.Fatalf("target account must survive every rejected attempt: %v", err)
	}
	if stored.Status != domain.AccountActive || stored.Email != "bob@b.example" ||
		stored.Phone != "13800000002" || stored.EmailVerifiedAt != nil {
		t.Fatalf("rejected attempts changed the account: %+v", stored)
	}
	if !passwordhash.Default().Verify(stored.PasswordHash, "V1ctimPass!") {
		t.Fatal("rejected attempts changed the password")
	}

	// 同一请求在租户级权威下必须成功：证明上面的 403 来自目标校验，
	// 而不是端点本身不可用。
	tenantWide := handler.NewRouter(fullRouterDeps(nil, nil,
		newUserSvcForTest(userRepo, orgRepo), orgRepo, userRepo))
	w := doJSONWithOrg(t, tenantWide, "PATCH", "/api/v1/users/u-orgb", `{"display_name":"renamed"}`, "t_scope", "")
	if w.Code != http.StatusOK {
		t.Fatalf("tenant-wide update: status = %d, body = %s", w.Code, w.Body.String())
	}
}
