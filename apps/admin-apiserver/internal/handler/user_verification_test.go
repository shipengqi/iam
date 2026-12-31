package handler_test

import (
	"context"
	"encoding/json"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/repository"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type verificationAuthorizer struct {
	allow     bool
	resources []string
}

func (a *verificationAuthorizer) Authorize(_ context.Context, in *authpb.AuthorizeRequest, _ ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	a.resources = append(a.resources, in.Resource)
	return &authpb.AuthorizeResponse{Allowed: a.allow && in.TenantId == "t_1", UserId: "admin1", TenantId: "t_1", IdentityTenantId: "t_1"}, nil
}

type verificationRequester struct{ calls []string }

func (r *verificationRequester) Send(_ context.Context, tenant, user, actor string) error {
	r.calls = append(r.calls, tenant+":"+user+":"+actor)
	return nil
}

func TestVerificationRoutesAuthorizeTargetAndAuditActor(t *testing.T) {
	repo := repository.NewMemoryUserRepository()
	orgs := repository.NewMemoryOrgRepository()
	requester := &verificationRequester{}
	svc := newUserSvcForTest(repo, orgs, func(deps *service.UserServiceDeps) { deps.Verification = requester })
	user, err := svc.Create(domain.WithTenant(context.Background(), "t_1"), service.UserCreateInput{Email: "alice@example.com", Password: "Str0ng!Password"})
	if err != nil {
		t.Fatal(err)
	}
	authorizer := &verificationAuthorizer{}
	deps := fullRouterDeps(nil, service.NewOrgService(orgs, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{}), svc, orgs, repo)
	deps.Auth = authorizer
	router := handler.NewRouter(deps)
	body, _ := json.Marshal(map[string]string{"email": user.Email})
	for _, action := range []string{"resend", "confirm"} {
		path := "/api/v1/users/" + user.ID + "/email-verification/" + action
		w := doVerificationJSON(t, router, "POST", path, string(body), "t_1")
		if w.Code != http.StatusForbidden {
			t.Fatalf("unauthorized %s: %d %s", action, w.Code, w.Body.String())
		}
	}
	if len(requester.calls) != 0 {
		t.Fatal("unauthorized request sent verification")
	}
	stored, _ := repo.GetByID(domain.WithTenant(context.Background(), "t_1"), user.ID)
	if stored.EmailVerifiedAt != nil {
		t.Fatal("unauthorized request verified email")
	}
	authorizer.allow = true
	w := doVerificationJSON(t, router, "POST", "/api/v1/users/"+user.ID+"/email-verification/resend", "", "t_1")
	if w.Code != http.StatusAccepted {
		t.Fatalf("resend: %d %s", w.Code, w.Body.String())
	}
	if len(requester.calls) != 1 || requester.calls[0] != "t_1:"+user.ID+":admin1" {
		t.Fatalf("wrong trusted actor/target: %v", requester.calls)
	}
	w = doVerificationJSON(t, router, "POST", "/api/v1/users/"+user.ID+"/email-verification/confirm", string(body), "other")
	if w.Code != http.StatusForbidden {
		t.Fatalf("cross-tenant confirmation: %d", w.Code)
	}
	w = doVerificationJSON(t, router, "POST", "/api/v1/users/"+user.ID+"/email-verification/confirm", string(body), "t_1")
	if w.Code != http.StatusOK {
		t.Fatalf("confirm: %d %s", w.Code, w.Body.String())
	}
	var result struct {
		Data struct {
			EmailVerifiedAt *string `json:"email_verified_at"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || result.Data.EmailVerifiedAt == nil {
		t.Fatalf("management verification state missing: %s", w.Body.String())
	}
}

func TestVerificationResponseUsesTheMemberReadProjection(t *testing.T) {
	repo := repository.NewMemoryUserRepository()
	orgs := repository.NewMemoryOrgRepository()
	until := time.Now().Add(time.Hour).UTC()
	reader := &suppliedLockouts{until: &until}
	svc := newUserSvcForTest(repo, orgs)
	deps := fullRouterDeps(nil, service.NewOrgService(orgs, testsupport.NoopUnitOfWork{}, testsupport.TenantWideScope{}), svc, orgs, repo)
	deps.MemberSvc = service.NewMemberService(testsupport.NewMemberStore(repo), testsupport.TenantWideScope{}, reader)
	router := handler.NewRouter(deps)
	user, err := svc.Create(domain.WithTenant(context.Background(), "t_1"), service.UserCreateInput{
		Email: "alice@example.com", Password: "Str0ng!Pass",
	})
	if err != nil {
		t.Fatal(err)
	}

	get := doJSON(t, router, "GET", "/api/v1/users/"+user.ID, "", "t_1")
	confirm := doJSON(t, router, "POST", "/api/v1/users/"+user.ID+"/email-verification/confirm",
		`{"email":"alice@example.com"}`, "t_1")
	if get.Code != http.StatusOK || confirm.Code != http.StatusOK {
		t.Fatalf("get=%d confirm=%d: %s %s", get.Code, confirm.Code, get.Body.String(), confirm.Body.String())
	}
	var getEnv, confirmEnv struct {
		Data map[string]any `json:"data"`
	}
	_ = json.Unmarshal(get.Body.Bytes(), &getEnv)
	_ = json.Unmarshal(confirm.Body.Bytes(), &confirmEnv)
	if getEnv.Data["locked_until"] == nil || confirmEnv.Data["locked_until"] == nil {
		t.Fatalf("locked_until missing from one projection: get=%v confirm=%v", getEnv.Data, confirmEnv.Data)
	}
	for key := range getEnv.Data {
		if _, ok := confirmEnv.Data[key]; !ok {
			t.Fatalf("confirm response dropped %q from the member projection", key)
		}
	}
	if _, ok := getEnv.Data["username"]; !ok {
		t.Fatalf("getUser did not use the member projection: %v", getEnv.Data)
	}
}

func doVerificationJSON(t *testing.T, h http.Handler, method, path, body, tenant string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer trusted-test-token")
	req.Header.Set("X-Tenant-ID", tenant)
	req.Header.Set("X-User-ID", "forged-actor")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
