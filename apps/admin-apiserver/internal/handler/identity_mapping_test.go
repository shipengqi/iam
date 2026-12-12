package handler_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/iam-platform/iam/apps/admin-apiserver/internal/handler"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/service"
	"github.com/iam-platform/iam/apps/admin-apiserver/internal/testsupport"
	"github.com/iam-platform/iam/packages/go/domain"
	fedbinding "github.com/iam-platform/iam/packages/go/platform/federation"
	authpb "github.com/iam-platform/iam/packages/go/proto"
	"google.golang.org/grpc"
)

type mappingCall struct {
	tenantID, actorID, userID, namespace, subject string
}

type fakeMappingWriter struct {
	calls mappingCall
	err   error
}

func (f *fakeMappingWriter) Prebind(_ context.Context, tenantID, actorID, userID string, src fedbinding.Source, _ *domain.FederatedIdentity) error {
	f.calls = mappingCall{tenantID: tenantID, actorID: actorID, userID: userID,
		namespace: src.Namespace, subject: src.Subject}
	return f.err
}

type fakeAuthorizeClient struct{}

func (fakeAuthorizeClient) Authorize(_ context.Context, _ *authpb.AuthorizeRequest, _ ...grpc.CallOption) (*authpb.AuthorizeResponse, error) {
	return &authpb.AuthorizeResponse{
		Allowed: true, UserId: "u-admin", TenantId: "t_test",
		IdentityTenantId: "t-platform", Roles: []string{"tenant-admin"},
	}, nil
}

const mappingBody = `{"user_id":"u-target","provider_key":"corp","subject":"stable-subject","email":"same@example.com","email_verified":false}`

func newMappingRouter(t *testing.T, writer *fakeMappingWriter, withAuth bool) (http.Handler, *fakeIDPRepo) {
	t.Helper()
	idps := &fakeIDPRepo{providers: map[string]*domain.IdentityProvider{}, stored: map[string]string{}}
	if err := idps.Create(context.Background(), &domain.IdentityProvider{
		ID: "idp_map", TenantID: "t_test", Key: "corp", Type: "oidc", Name: "Corp",
		Config: oidcTestConfig, Status: "active",
	}); err != nil {
		t.Fatal(err)
	}
	tokens := &fakeSCIMTokenRepo{tokens: map[string]*domain.SCIMToken{}}
	deps := fullRouterDeps(nil, nil, nil, nil, nil)
	deps.IdPSvc = service.NewIdPService(idps)
	deps.SCIMTokenSvc = service.NewSCIMTokenService(tokens, nil, testsupport.TenantWideScope{})
	deps.IdentityMappings = writer
	if withAuth {
		deps.Auth = fakeAuthorizeClient{}
	}
	return handler.NewRouter(deps), idps
}

func TestIdentityMappingRequiresVerifiedActorAndStableSource(t *testing.T) {
	writer := &fakeMappingWriter{}
	router, _ := newMappingRouter(t, writer, true)
	req := httptest.NewRequest("POST", "/api/v1/identity-mappings", strings.NewReader(mappingBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t_test")
	req.Header.Set("Authorization", "Bearer test-token")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != 201 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if writer.calls.actorID != "u-admin" || writer.calls.tenantID != "t_test" ||
		writer.calls.userID != "u-target" || writer.calls.subject != "stable-subject" ||
		writer.calls.namespace != "oidc:https://idp.example.com" {
		t.Fatalf("mapping call = %+v", writer.calls)
	}
	if !strings.Contains(w.Body.String(), "oidc:https://idp.example.com") {
		t.Fatalf("response missing source namespace: %s", w.Body.String())
	}
}

func TestIdentityMappingFailsClosedWithoutActor(t *testing.T) {
	writer := &fakeMappingWriter{}
	router, _ := newMappingRouter(t, writer, false)
	req := httptest.NewRequest("POST", "/api/v1/identity-mappings", strings.NewReader(mappingBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", "t_test")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("missing actor status = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestIdentityMappingErrorMapping(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int
	}{
		{fedbinding.ErrLinkConflict, 409},
		{fedbinding.ErrAccountNotActive, 404},
		{fedbinding.ErrSourceInvalid, 400},
	} {
		writer := &fakeMappingWriter{err: tc.err}
		router, _ := newMappingRouter(t, writer, true)
		req := httptest.NewRequest("POST", "/api/v1/identity-mappings", strings.NewReader(mappingBody))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Tenant-ID", "t_test")
		req.Header.Set("Authorization", "Bearer test-token")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Fatalf("err %v: status = %d, body = %s", tc.err, w.Code, w.Body.String())
		}
	}
}
